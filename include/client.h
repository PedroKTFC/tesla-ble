#pragma once

#include <string>
#include <memory>     // Add this for std::shared_ptr
#include <functional> // Add this for std::function
#include "psa/crypto.h"
#include <chrono>

#include "defs.h"
#include "peer.h"
#include "car_server.pb.h"
#include "universal_message.pb.h"
#include "vcsec.pb.h"
#include "keys.pb.h"

namespace TeslaBLE
{
  enum class CompressionMode : uint8_t
  {
    NONE,
    ZLIB
  };
  class Client
  {
    private:
        // Helper struct to configure vehicle actions
        struct VehicleActionConfig
        {
            pb_size_t action_type; // This should be the same type as which_vehicle_action_msg in CarServer_VehicleAction
            void *action_data;
            void (*configure_action)(CarServer_VehicleAction &, void *);
        };
        void setCompressionMode (CompressionMode mode)
        {
          compression_mode_ = mode;
        }
  public:
    Client()
        : session_vcsec_(std::make_unique<Peer> (UniversalMessage_Domain_DOMAIN_VEHICLE_SECURITY)),
          session_infotainment_(std::make_unique<Peer>(UniversalMessage_Domain_DOMAIN_INFOTAINMENT))
    {
    }

    int createPrivateKey();

    void setVIN(const char *vin);

    void setConnectionID(const pb_byte_t *connectionID);

    int loadPrivateKey(
        const uint8_t *private_key_buffer,
        size_t key_size);

    int getPrivateKey(
        pb_byte_t *output_buffer,
        size_t output_buffer_length,
        size_t *output_length);

    int getPublicKey(
        pb_byte_t *output_buffer,
        size_t output_buffer_length);

    int buildWhiteListMessage(
        Keys_Role role,
        VCSEC_KeyFormFactor form_factor,
        pb_byte_t *output_buffer,
        size_t *output_length);

    static int parseFromVCSECMessage(
        const UniversalMessage_RoutableMessage_protobuf_message_as_bytes_t *input_buffer,
        VCSEC_FromVCSECMessage *output);

    static int parseUniversalMessage(
        pb_byte_t *input_buffer,
        size_t input_size,
        UniversalMessage_RoutableMessage *output);

    static int parseUniversalMessageBLE(
        pb_byte_t *input_buffer,
        size_t input_buffer_length,
        UniversalMessage_RoutableMessage *output);

    static int parseVCSECInformationRequest(
        const UniversalMessage_RoutableMessage_protobuf_message_as_bytes_t *input_buffer,
        VCSEC_InformationRequest *output);

    static int parsePayloadSessionInfo(
        const UniversalMessage_RoutableMessage_session_info_t *input_buffer,
        Signatures_SessionInfo *output);

    static int parsePayloadUnsignedMessage(
        UniversalMessage_RoutableMessage_protobuf_message_as_bytes_t *input_buffer,
        VCSEC_UnsignedMessage *output);
    int parsePayloadCarServerResponse (const UniversalMessage_RoutableMessage_protobuf_message_as_bytes_t *input_buffer,
                                      Signatures_SignatureData                                            *signature_data,
                                      pb_size_t                                                            which_sub_sigData,       
                                      UniversalMessage_MessageFault_E                                      signed_message_fault,
                                      CarServer_Response                                                  *output,
                                      uint32_t                                                             flags);
    int buildSessionInfoRequestMessage(
        UniversalMessage_Domain domain,
        pb_byte_t *output_buffer,
        size_t *output_length);

    int buildKeySummary(
        pb_byte_t *output_buffer,
        size_t *output_length);

    int buildUnsignedMessagePayload(
        VCSEC_UnsignedMessage *message,
        pb_byte_t *output_buffer,
        size_t *output_length,
        bool encryptPayload = false);

    int buildCarServerActionPayload(
        CarServer_Action *action,
        pb_byte_t *output_buffer,
        size_t *output_length);

    int buildUniversalMessageWithPayload (const pb_byte_t         *payload,
                                          size_t                   payload_length,
                                          UniversalMessage_Domain  domain,
                                          pb_byte_t               *output_buffer,
                                          size_t                  *output_length,
                                          bool                     encryptPayload = false,
                                          uint32_t                 extra_flags = 0);

    int buildVCSECInformationRequestMessage(
        VCSEC_InformationRequestType request_type,
        pb_byte_t *output_buffer,
        size_t *output_length,
        uint32_t key_slot = 0);

    int buildVCSECActionMessage(
        const VCSEC_RKEAction_E action,
        pb_byte_t *output_buffer, size_t *output_length);

    int buildVCSECClosureMoveRequestMessage (
        const VCSEC_ClosureMoveRequest& request,
        pb_byte_t *output_buffer,
        size_t *output_length);

    int buildCarServerActionMessage(
        const CarServer_VehicleAction *vehicle_action,
        pb_byte_t *output_buffer,
        size_t *output_length);

    int buildChargingAmpsMessage(
        int32_t amps,
        pb_byte_t *output_buffer,
        size_t *output_length);

    int buildChargingSetLimitMessage(
        int32_t percent,
        pb_byte_t *output_buffer,
        size_t *output_length);

    int buildHVACMessage(
        bool isOn,
        pb_byte_t *output_buffer,
        size_t *output_length);

    int buildHVACSteeringHeaterMessage(
        bool isOn,
        pb_byte_t *output_buffer,
        size_t *output_length);

    int buildChargingSwitchMessage(
        bool isOn,
        pb_byte_t *output_buffer,
        size_t *output_length);

    int buildSentrySwitchMessage(
        bool isOn,
        pb_byte_t *output_buffer,
        size_t *output_length);

    Peer *getPeer(UniversalMessage_Domain domain)
    {
      if (domain == UniversalMessage_Domain_DOMAIN_VEHICLE_SECURITY)
      {
        return session_vcsec_.get();
      }
      else if (domain == UniversalMessage_Domain_DOMAIN_INFOTAINMENT)
      {
        return session_infotainment_.get();
      }
      return nullptr;
    }
    void setCompressionMode (CompressionMode mode)
    {
      compression_mode_ = mode;
    }

  protected:
    std::unique_ptr<Peer> session_vcsec_;
    std::unique_ptr<Peer> session_infotainment_;
    UniversalMessage_RoutableMessage universal_message_;
    VCSEC_UnsignedMessage unsigned_message_;
    CarServer_Action action_message_;
    struct CryptoContext
    {
        psa_key_id_t private_key = PSA_KEY_ID_NULL;
        bool initialised = false;
    };
    CryptoContext crypto_context_;
    CompressionMode compression_mode_ = CompressionMode::NONE;
    unsigned char public_key_id_[4];
    static constexpr size_t PUBLIC_KEY_SIZE = 65;
    uint8_t public_key_[PUBLIC_KEY_SIZE];
    size_t public_key_size_ = 0;
    pb_byte_t connectionID[16];
    const char *VIN = "";

        pb_byte_t last_request_tag_[16];             // Store the last request's authentication tag
        Signatures_SignatureType last_request_type_; // Store the authentication type used

        pb_byte_t last_request_hash_[17]; // 1 byte type + 16 bytes tag
    size_t last_request_hash_length_;

    static void insertLength (size_t input_buffer_length,
                             pb_byte_t *output_buffer,
                             size_t *output_length);

    int generatePublicKey();

    int GenerateKeyId();
  };
} // namespace TeslaBLE
