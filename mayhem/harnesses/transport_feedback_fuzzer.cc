// Fuzzes transport-wide congestion-control feedback parsing as
// SenderBandwidthEstimationHandler::read does it (erizo/src/erizo/rtp/
// SenderBandwidthEstimantionHandler.cpp): walk the compound RTCP packet with
// RtpUtils::forEachRtcpBlock and hand each transport-wide feedback block, with the length its
// header claims, to webrtc::rtcp::TransportFeedback::ParseFrom from the vendored webrtc.
//
// Input: one RTCP packet as received from the transport (<= 1500 bytes).
#include <arpa/inet.h>

#include <cstddef>
#include <cstdint>
#include <memory>

#include "rtp/RtpUtils.h"
#include "webrtc/modules/rtp_rtcp/source/rtcp_packet/transport_feedback.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size > 1500) return -1;  // DataPacket holds at most 1500 bytes
  auto packet = std::make_shared<erizo::DataPacket>(0, reinterpret_cast<const char *>(data),
                                                    static_cast<int>(size), erizo::VIDEO_PACKET, 0);
  volatile int64_t sink = 0;
  erizo::RtpUtils::forEachRtcpBlock(packet, [&sink](erizo::RtcpHeader *chead) {
    if (!chead->isTransportWideFeedback()) return;
    std::unique_ptr<webrtc::rtcp::TransportFeedback> fb = webrtc::rtcp::TransportFeedback::ParseFrom(
        reinterpret_cast<uint8_t *>(chead), (ntohs(chead->length) + 1) * 4);
    if (!fb) return;
    sink += fb->GetBaseSequence() + fb->GetPacketStatusCount() + fb->GetBaseTimeUs();
    for (const auto &p : fb->GetReceivedPackets()) sink += p.sequence_number() + p.delta_us();
    sink += fb->GetAllPackets().size();
  });
  return 0;
}
