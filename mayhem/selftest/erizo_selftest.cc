// Known-answer tests for the erizo code the fuzz targets exercise (Depacketizer, VP8/VP9/H264
// payload parsers, RTCP utilities, RTP extension processor, RtcpForwarder). The cases follow
// upstream's gtest suite (erizo/src/test/media/DepacketizerTest.cpp,
// test/rtp/RtpExtensionProcessorTest.cpp), which needs the full liberizo + gmock to build.
// Prints "PASS <name>" / "FAIL <name>" per case and a final "SUMMARY <passed> <failed>".
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <memory>
#include <string>
#include <vector>

#include "media/Depacketizer.h"
#include "rtp/RtcpForwarder.h"
#include "rtp/RtpExtensionProcessor.h"
#include "rtp/RtpH264Parser.h"
#include "rtp/RtpUtils.h"
#include "rtp/RtpVP8Parser.h"
#include "rtp/RtpVP9Parser.h"

static int g_pass = 0, g_fail = 0;
static void check(bool ok, const char *name) {
  printf("%s %s\n", ok ? "PASS" : "FAIL", name);
  (ok ? g_pass : g_fail)++;
}

// Builds an RTP packet: 12-byte header (PT 96) + payload.
static std::vector<unsigned char> rtp(uint16_t seq, bool marker, const std::vector<unsigned char> &payload) {
  erizo::RtpHeader h;
  h.setPayloadType(96);
  h.setSeqNumber(seq);
  h.setSSRC(0x1234);
  h.setMarker(marker);
  std::vector<unsigned char> out(reinterpret_cast<unsigned char *>(&h),
                                 reinterpret_cast<unsigned char *>(&h) + h.getHeaderLength());
  out.insert(out.end(), payload.begin(), payload.end());
  return out;
}

static void testVp8Parser() {
  erizo::RtpVP8Parser parser;
  // X=1 S=1 PartID=0 | I=1 | M=0 PictureID=0x25 | payload byte 0x00 (keyframe), 0xAA
  unsigned char buf[] = {0x90, 0x80, 0x25, 0x00, 0xAA};
  std::unique_ptr<erizo::RTPPayloadVP8> p(parser.parseVP8(buf, sizeof(buf)));
  check(p && p->beginningOfPartition, "vp8_parse_start_bit");
  check(p && p->hasPictureID && p->pictureID == 0x25, "vp8_parse_picture_id");
  check(p && p->frameType == erizo::kVP8IFrame, "vp8_parse_keyframe");
  check(p && p->dataLength == 2 && p->data == buf + 3, "vp8_parse_payload_offset");
  // 15-bit picture id: M=1
  unsigned char buf2[] = {0x90, 0x80, 0x81, 0x02, 0x01, 0xBB};
  std::unique_ptr<erizo::RTPPayloadVP8> p2(parser.parseVP8(buf2, sizeof(buf2)));
  check(p2 && p2->pictureID == 0x102 && p2->frameType == erizo::kVP8PFrame, "vp8_parse_long_picture_id");
}

static void testVp9Parser() {
  erizo::RtpVP9Parser parser;
  // I=1 P=0 L=1 F=0 B=1 E=1 V=0 | M=0 picid=0x11 | TID=2 U=0 SID=1 D=0 | TL0PICIDX=7 | payload
  unsigned char buf[] = {0xAC, 0x11, 0x42, 0x07, 0xDE, 0xAD};
  std::unique_ptr<erizo::RTPPayloadVP9> p(parser.parseVP9(buf, sizeof(buf)));
  check(p && p->hasPictureID && p->pictureID == 0x11, "vp9_parse_picture_id");
  check(p && p->hasLayerIndices && p->temporalID == 2 && p->spatialID == 1, "vp9_parse_layer_indices");
  check(p && p->tl0PicIdx == 7, "vp9_parse_tl0picidx");
  check(p && p->beginningOfLayerFrame && p->endingOfLayerFrame, "vp9_parse_begin_end");
  check(p && p->frameType == erizo::kVP9IFrame, "vp9_parse_keyframe");
}

static void testH264Parser() {
  erizo::RtpH264Parser parser;
  unsigned char single[] = {0x65, 0x01, 0x02};  // IDR slice
  std::unique_ptr<erizo::RTPPayloadH264> p(parser.parseH264(single, sizeof(single)));
  check(p && p->nal_type == erizo::single && p->frameType == erizo::kH264IFrame && p->dataLength == 3,
        "h264_parse_single_idr");
  unsigned char fu[] = {0x7C, 0x85, 0xAA, 0xBB};  // FU-A, start, type 5
  std::unique_ptr<erizo::RTPPayloadH264> f(parser.parseH264(fu, sizeof(fu)));
  check(f && f->nal_type == erizo::fragmented && f->start_bit && !f->end_bit &&
            f->fragment_nal_header == 0x65 && f->dataLength == 2,
        "h264_parse_fua_start");
  // STAP-A with two NALs of 2 and 1 bytes
  unsigned char stap[] = {0x78, 0x00, 0x02, 0x67, 0x42, 0x00, 0x01, 0x68};
  std::unique_ptr<erizo::RTPPayloadH264> s(parser.parseH264(stap, sizeof(stap)));
  const unsigned char expect[] = {0, 0, 0, 1, 0x67, 0x42, 0, 0, 0, 1, 0x68};
  check(s && s->nal_type == erizo::aggregated && s->unpacked_data_len == sizeof(expect) &&
            memcmp(s->unpacked_data.get(), expect, sizeof(expect)) == 0,
        "h264_parse_stapa_unpack");
}

static void testVp8Depacketizer() {
  auto d = std::make_unique<erizo::Vp8Depacketizer>();
  auto whole = rtp(1, true, {0x10, 0x00, 0x11, 0x22});
  d->fetchPacket(whole.data(), whole.size());
  bool deliver = d->processPacket();
  const unsigned char e1[] = {0x00, 0x11, 0x22};
  check(deliver && d->frameSize() == 3 && memcmp(d->frame(), e1, 3) == 0 && d->isKeyframe(),
        "vp8_depacketizer_single_packet_frame");
  d->reset();
  auto start = rtp(2, false, {0x10, 0x01, 0x33});
  auto mid = rtp(3, false, {0x00, 0x44});
  auto end = rtp(4, true, {0x00, 0x55});
  d->fetchPacket(start.data(), start.size());
  bool a = d->processPacket();
  d->fetchPacket(mid.data(), mid.size());
  bool b = d->processPacket();
  d->fetchPacket(end.data(), end.size());
  bool c = d->processPacket();
  const unsigned char e2[] = {0x01, 0x33, 0x44, 0x55};
  check(!a && !b && c && d->frameSize() == 4 && memcmp(d->frame(), e2, 4) == 0,
        "vp8_depacketizer_three_packet_frame");
  d->reset();
  check(d->frameSize() == 0 && !d->isKeyframe(), "vp8_depacketizer_reset");
}

static void testH264Depacketizer() {
  auto d = std::make_unique<erizo::H264Depacketizer>();
  auto single = rtp(1, true, {0x65, 0x01});
  d->fetchPacket(single.data(), single.size());
  const unsigned char e1[] = {0, 0, 0, 1, 0x65, 0x01};
  check(d->processPacket() && d->frameSize() == 6 && memcmp(d->frame(), e1, 6) == 0 && d->isKeyframe(),
        "h264_depacketizer_single_nal");
  d->reset();
  auto s = rtp(2, false, {0x7C, 0x85, 0xAA});
  auto e = rtp(3, true, {0x7C, 0x45, 0xBB});
  d->fetchPacket(s.data(), s.size());
  bool a = d->processPacket();
  d->fetchPacket(e.data(), e.size());
  bool b = d->processPacket();
  const unsigned char e2[] = {0, 0, 0, 1, 0x65, 0xAA, 0xBB};
  check(!a && b && d->frameSize() == 7 && memcmp(d->frame(), e2, 7) == 0, "h264_depacketizer_fua");
  // A single NAL in the middle of a fragmented frame drops the partial frame (upstream fix #1665).
  d->reset();
  d->fetchPacket(s.data(), s.size());
  d->processPacket();
  d->fetchPacket(single.data(), single.size());
  bool r = d->processPacket();
  check(!r && d->frameSize() == 0, "h264_depacketizer_single_after_fragment_resets");
}

static void testRtcpUtils() {
  auto pli = erizo::RtpUtils::createPLI(0x1111, 0x2222);
  check(erizo::RtpUtils::isPLI(pli) && !erizo::RtpUtils::isFIR(pli) && pli->length == 12, "rtcp_create_pli");
  auto fir = erizo::RtpUtils::createFIR(0x1111, 0x2222, 3);
  check(erizo::RtpUtils::isFIR(fir) && !erizo::RtpUtils::isPLI(fir), "rtcp_create_fir");
  auto remb = erizo::RtpUtils::createREMB(0x2222, {0x1111, 0x3333}, 300000);
  uint64_t bitrate = 0;
  int nssrc = 0, blocks = 0;
  erizo::RtpUtils::forEachRtcpBlock(remb, [&](erizo::RtcpHeader *h) {
    blocks++;
    if (h->isREMB()) {
      bitrate = h->getREMBBitRate();
      nssrc = h->getREMBNumSSRC();
    }
  });
  check(blocks == 1 && bitrate == 300000 && nssrc == 2, "rtcp_remb_roundtrip");
  // Compound packet: PLI + FIR, both blocks visited.
  std::vector<char> compound(pli->data, pli->data + pli->length);
  compound.insert(compound.end(), fir->data, fir->data + fir->length);
  auto both = std::make_shared<erizo::DataPacket>(0, compound.data(), compound.size(), erizo::VIDEO_PACKET, 0);
  int count = 0;
  erizo::RtpUtils::forEachRtcpBlock(both, [&](erizo::RtcpHeader *) { count++; });
  check(count == 2 && erizo::RtpUtils::isPLI(both) && erizo::RtpUtils::isFIR(both), "rtcp_compound_walk");
  // Generic NACK for seq 100 with BLP 0x0005.
  erizo::RtcpHeader nack;
  nack.setPacketType(RTCP_RTP_Feedback_PT);
  nack.setBlockCount(1);
  nack.setSSRC(0x2222);
  nack.setSourceSSRC(0x1111);
  nack.setNackPid(100);
  nack.setNackBlp(5);
  nack.setLength(3);
  uint16_t got_seq = 0, got_blp = 0;
  erizo::RtpUtils::forEachNack(&nack, [&](uint16_t seq, uint16_t blp, erizo::RtcpHeader *) {
    got_seq = seq;
    got_blp = blp;
  });
  check(got_seq == 100 && got_blp == 5, "rtcp_for_each_nack");
  // RTP padding length comes from the last byte when the P bit is set.
  auto padded = rtp(1, false, {0xAA, 0x00, 0x00, 0x03});
  padded[0] |= 0x20;
  auto pp = std::make_shared<erizo::DataPacket>(0, reinterpret_cast<char *>(padded.data()), padded.size(),
                                                erizo::VIDEO_PACKET, 0);
  check(erizo::RtpUtils::getPaddingLength(pp) == 3, "rtp_padding_length");
}

static void testExtensionProcessor() {
  std::vector<erizo::ExtMap> maps = {{erizo::MID, "urn:ietf:params:rtp-hdrext:sdes:mid"},
                                     {erizo::VIDEO_ORIENTATION, "urn:3gpp:video-orientation"}};
  erizo::RtpExtensionProcessor processor(maps);
  check(processor.isValidExtension("urn:3gpp:video-orientation") &&
            !processor.isValidExtension("urn:ietf:params:rtp-hdrext:toffset"),
        "ext_valid_extensions");
  processor.setExtension(erizo::VIDEO_TYPE, erizo::MID, erizo::MID);
  processor.setExtension(erizo::VIDEO_TYPE, erizo::VIDEO_ORIENTATION, erizo::VIDEO_ORIENTATION);
  // Header with one-byte extensions: orientation (1 byte: 0x01 = 90 deg) and mid "7".
  erizo::RtpHeader h;
  h.setPayloadType(96);
  h.setSSRC(0x1234);
  h.setExtension(1);
  h.setExtId(0xBEDE);
  h.setExtLength(1);
  std::vector<char> buf(reinterpret_cast<char *>(&h), reinterpret_cast<char *>(&h) + 16);
  const char ext[] = {static_cast<char>(erizo::VIDEO_ORIENTATION << 4), 0x01,
                      static_cast<char>(erizo::MID << 4), '7'};
  buf.insert(buf.end(), ext, ext + 4);
  buf.push_back(0x10);
  auto pkt = std::make_shared<erizo::DataPacket>(0, buf.data(), buf.size(), erizo::VIDEO_PACKET, 0);
  processor.processRtpExtensions(pkt);
  check(processor.getVideoRotation() == erizo::kVideoRotation_90, "ext_video_orientation");
  check(processor.getMid() == "7", "ext_mid");
  processor.removeMidAndRidExtensions(pkt);
  check(pkt->data[16] == static_cast<char>(erizo::VIDEO_ORIENTATION << 4) && pkt->data[18] == 0 &&
            pkt->data[19] == 0,
        "ext_remove_mid");
}

namespace {
class StubSink : public erizo::MediaSink {
 public:
  StubSink() { setVideoSinkSSRC(0x3333); setAudioSinkSSRC(0x4444); }
  boost::future<void> close() override { return boost::make_ready_future(); }
 private:
  int deliverAudioData_(std::shared_ptr<erizo::DataPacket>) override { return 0; }
  int deliverVideoData_(std::shared_ptr<erizo::DataPacket>) override { return 0; }
  int deliverEvent_(erizo::MediaEventPtr) override { return 0; }
};
class StubSource : public erizo::MediaSource {
 public:
  StubSource() { setVideoSourceSSRC(0x1111); setAudioSourceSSRC(0x2222); }
  int sendPLI() override { return 0; }
  boost::future<void> close() override { return boost::make_ready_future(); }
};
}  // namespace

static void testRtcpForwarder() {
  StubSink sink;
  StubSource source;
  erizo::RtcpForwarder fwd(&sink, &source);
  fwd.addSourceSsrc(0x1111);
  // A receiver report about the video source is forwarded with the video sink's SSRC.
  erizo::RtcpHeader rr;
  rr.setPacketType(RTCP_Receiver_PT);
  rr.setBlockCount(1);
  rr.setSSRC(0x9999);
  rr.setSourceSSRC(0x1111);
  rr.setLength(7);
  char buf[32];
  memcpy(buf, &rr, sizeof(buf));
  int len = fwd.analyzeFeedback(buf, sizeof(buf));
  auto *h = reinterpret_cast<erizo::RtcpHeader *>(buf);
  check(len == 32 && h->getSSRC() == 0x3333 && h->getSourceSSRC() == 0x1111, "forwarder_rewrites_rr_ssrc");
  // A BYE is dropped.
  erizo::RtcpHeader bye;
  bye.setPacketType(RTCP_BYE);
  bye.setBlockCount(1);
  bye.setSSRC(0x9999);
  bye.setLength(1);
  check(fwd.analyzeFeedback(reinterpret_cast<char *>(&bye), 8) == 0, "forwarder_drops_bye");
}

int main() {
  testVp8Parser();
  testVp9Parser();
  testH264Parser();
  testVp8Depacketizer();
  testH264Depacketizer();
  testRtcpUtils();
  testExtensionProcessor();
  testRtcpForwarder();
  printf("SUMMARY %d %d\n", g_pass, g_fail);
  return g_fail ? 1 : 0;
}
