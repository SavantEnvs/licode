// Fuzzes erizo's compound-RTCP walking (RtpUtils::forEachRtcpBlock / forEachNack / isPLI /
// isFIR) and the RtcpHeader accessors every RTCP handler reads, plus
// RtpUtils::getPaddingLength on the same packet read as RTP.
//
// Input: one packet as received from the transport (<= 1500 bytes, the DataPacket size).
#include <cstddef>
#include <cstdint>
#include <memory>

#include "rtp/RtpUtils.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size > 1500) return -1;  // DataPacket holds at most 1500 bytes
  auto packet = std::make_shared<erizo::DataPacket>(0, reinterpret_cast<const char *>(data),
                                                    static_cast<int>(size), erizo::VIDEO_PACKET, 0);
  volatile uint64_t sink = 0;
  erizo::RtpUtils::forEachRtcpBlock(packet, [&sink](erizo::RtcpHeader *chead) {
    sink += chead->getPacketType() + chead->getBlockCount() + chead->getSSRC() +
            chead->getSourceSSRC();
    switch (chead->getPacketType()) {
      case RTCP_Sender_PT:
        sink += chead->getNtpTimestamp() + chead->getPacketsSent() + chead->getOctetsSent();
        break;
      case RTCP_Receiver_PT:
        sink += chead->getFractionLost() + chead->getLostPackets() + chead->getHighestSeqnum() +
                chead->getJitter() + chead->getLastSr() + chead->getDelaySinceLastSr();
        break;
      case RTCP_RTP_Feedback_PT:
        erizo::RtpUtils::forEachNack(chead, [&sink](uint16_t seq, uint16_t plb, erizo::RtcpHeader *) {
          sink += seq + plb;
        });
        break;
      case RTCP_PS_Feedback_PT:
        if (chead->getBlockCount() == RTCP_AFB) {
          char *uniqueId = reinterpret_cast<char *>(&chead->report.rembPacket.uniqueid);
          if (uniqueId[0] == 'R' && uniqueId[1] == 'E' && uniqueId[2] == 'M' && uniqueId[3] == 'B') {
            sink += chead->getREMBBitRate() + chead->getREMBNumSSRC();
          }
        }
        break;
      default:
        break;
    }
  });
  sink += erizo::RtpUtils::isPLI(packet);
  sink += erizo::RtpUtils::isFIR(packet);
  if (size >= 12) {
    sink += erizo::RtpUtils::getPaddingLength(packet);
  }
  return 0;
}
