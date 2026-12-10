// Fuzzes erizo::RtcpForwarder, the RtcpProcessor a MediaStream uses to rewrite RTCP
// feedback (RR, NACK, REMB, PLI/FIR) arriving from a subscriber before forwarding it to the
// publisher: analyzeFeedback() on the raw compound packet, and analyzeSr() on each sender
// report block, as RtcpProcessorHandler::read does.
//
// Input: one RTCP packet as received from the transport (<= 1500 bytes).
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>

#include "rtp/RtcpForwarder.h"
#include "rtp/RtpUtils.h"

namespace {
constexpr uint32_t kVideoSourceSsrc = 0x11111111;
constexpr uint32_t kAudioSourceSsrc = 0x22222222;
constexpr uint32_t kVideoSinkSsrc = 0x33333333;
constexpr uint32_t kAudioSinkSsrc = 0x44444444;

class StubSink : public erizo::MediaSink {
 public:
  StubSink() {
    setVideoSinkSSRC(kVideoSinkSsrc);
    setAudioSinkSSRC(kAudioSinkSsrc);
  }
  boost::future<void> close() override { return boost::make_ready_future(); }

 private:
  int deliverAudioData_(std::shared_ptr<erizo::DataPacket>) override { return 0; }
  int deliverVideoData_(std::shared_ptr<erizo::DataPacket>) override { return 0; }
  int deliverEvent_(erizo::MediaEventPtr) override { return 0; }
};

class StubSource : public erizo::MediaSource {
 public:
  StubSource() {
    setVideoSourceSSRC(kVideoSourceSsrc);
    setAudioSourceSSRC(kAudioSourceSsrc);
  }
  int sendPLI() override { return 0; }
  boost::future<void> close() override { return boost::make_ready_future(); }
};
}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size > 1500) return -1;  // DataPacket holds at most 1500 bytes
  StubSink sink;
  StubSource source;
  erizo::RtcpForwarder forwarder(&sink, &source);
  forwarder.addSourceSsrc(kVideoSourceSsrc);
  forwarder.addSourceSsrc(kAudioSourceSsrc);

  auto packet = std::make_shared<erizo::DataPacket>(0, reinterpret_cast<const char *>(data),
                                                    static_cast<int>(size), erizo::VIDEO_PACKET, 0);
  erizo::RtpUtils::forEachRtcpBlock(packet, [&forwarder](erizo::RtcpHeader *chead) {
    if (chead->isSenderReport()) forwarder.analyzeSr(chead);
  });
  volatile int out = forwarder.analyzeFeedback(packet->data, packet->length);
  (void)out;
  return 0;
}
