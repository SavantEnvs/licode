// Fuzzes erizo::RtpExtensionProcessor::processRtpExtensions and removeMidAndRidExtensions,
// which MediaStream runs on every incoming RTP packet to walk and rewrite the RFC 5285
// one-byte header extensions (abs-send-time, video orientation, transport-cc, mid, rid).
//
// Input: byte 0 = flags (bit 0: audio instead of video packet, bit 1: packet carries a
// transport sequence number); the rest is the RTP packet (<= 1500 bytes, the DataPacket size).
#include <cstddef>
#include <cstdint>
#include <memory>
#include <vector>

#include "rtp/RtpExtensionProcessor.h"

namespace {
// The extension set MediaStream negotiates (erizo/src/erizo/MediaStream.cpp / the default
// SDP of erizo_controller), with the ids browsers commonly use.
const std::vector<erizo::ExtMap> &extMappings() {
  static const std::vector<erizo::ExtMap> maps = {
      {1, "urn:ietf:params:rtp-hdrext:ssrc-audio-level"},
      {2, "http://www.webrtc.org/experiments/rtp-hdrext/abs-send-time"},
      {3, "urn:ietf:params:rtp-hdrext:toffset"},
      {4, "urn:3gpp:video-orientation"},
      {5, "http://www.ietf.org/id/draft-holmer-rmcat-transport-wide-cc-extensions-01"},
      {6, "http://www.webrtc.org/experiments/rtp-hdrext/playout-delay"},
      {9, "urn:ietf:params:rtp-hdrext:sdes:mid"},
      {10, "urn:ietf:params:rtp-hdrext:sdes:rtp-stream-id"},
  };
  return maps;
}
const erizo::RTPExtensions kInternal[] = {
    erizo::SSRC_AUDIO_LEVEL, erizo::ABS_SEND_TIME, erizo::TOFFSET, erizo::VIDEO_ORIENTATION,
    erizo::TRANSPORT_CC, erizo::PLAYBACK_TIME, erizo::MID, erizo::RTP_ID};
}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 1 || size - 1 > 1500) return -1;  // DataPacket holds at most 1500 bytes
  uint8_t flags = data[0];
  data++;
  size--;

  // A fresh processor per input: it keeps mid/rid/orientation state between packets.
  erizo::RtpExtensionProcessor processor(extMappings());
  for (size_t i = 0; i < extMappings().size(); i++) {
    processor.setExtension(erizo::VIDEO_TYPE, extMappings()[i].value, kInternal[i]);
    processor.setExtension(erizo::AUDIO_TYPE, extMappings()[i].value, kInternal[i]);
  }

  auto packet = std::make_shared<erizo::DataPacket>(
      0, reinterpret_cast<const char *>(data), static_cast<int>(size),
      (flags & 1) ? erizo::AUDIO_PACKET : erizo::VIDEO_PACKET, 0);
  if (flags & 2) packet->transport_sequence_number = 0x1234;
  volatile uint32_t sink = processor.processRtpExtensions(packet);
  sink += processor.getVideoRotation();
  sink += processor.getMid().size() + processor.getRid().size();
  sink += processor.removeMidAndRidExtensions(packet);
  return 0;
}
