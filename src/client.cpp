// https://github.com/platformio/platform-espressif32/issues/957
// specifically set when compiling with ESP-IDF

#include <string>

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <miniz.h>
#include <iomanip>
//#include <esphome/core/helpers.h>
#include <pb_decode.h>
#include <pb_encode.h>
#include <sstream>

#ifdef ESP_PLATFORM
#ifndef LOG_LOCAL_LEVEL
#define LOG_LOCAL_LEVEL ESP_LOG_INFO // Enable info logging level (otherwise would be error)
#endif
#endif

//#include "helpers.h"
#include "car_server.pb.h"
#include "client.h"
#include "keys.pb.h"
#include "universal_message.pb.h"
#include "vcsec.pb.h"
//#include "peer.h"
#include "vehicle.pb.h"
#include "tb_utils.h"
#include "errors.h"
//#define LOG_LOCAL_LEVEL ESP_LOG_INFO

namespace TeslaBLE
{
  void Client::setVIN(const char *vin)
  {
    this->VIN = vin;
    session_vcsec_->setVIN(vin);
    session_infotainment_->setVIN(vin);
  }
  void Client::setConnectionID(const pb_byte_t *connection_id)
  {
    memcpy(this->connectionID, connection_id, 16);
  }

  template<typename T>
  int decodeProtoBuffer (const pb_byte_t* data, size_t size,
                         const pb_msgdesc_t* fields,
                         T* output,
                         const char* tag)
  {
      pb_istream_t stream = pb_istream_from_buffer(data, size);
      if (!pb_decode(&stream, fields, output))
      {
          LOG_ERROR("[%s] Decode failed: %s", tag, PB_GET_ERROR(&stream));
          return TeslaBLE_Status_E_ERROR_PB_DECODING;
      }
      if (stream.bytes_left != 0)
      {
          LOG_WARNING("[%s] %d extra bytes", tag, (int)stream.bytes_left);
      }
      return TeslaBLE_Status_E_OK;
  }
/*
*  PSA does not process PEM structures so, to maintain backward compatibility with the original non-PSA implementation, we have to decode the PEM stored
*  in NVS and extract the private scalar from the ASN.1 EC private-key structure in this helper. It also checks the curve OID is prime256v1 (P-256).
*/
static bool extract_p256_private_key (const unsigned char *pem_data,
                                      size_t pem_length,
                                      std::array<uint8_t, 32> &private_key)
  {
    if ((pem_data == nullptr) || (pem_length == 0))
    {
      LOG_ERROR ("Invalid PEM input");
      return false;
    }
    static constexpr char PEM_BEGIN[]  = "-----BEGIN EC PRIVATE KEY-----";
    static constexpr char PEM_END[]    = "-----END EC PRIVATE KEY-----";
    static constexpr char BASE64[]     = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string pem(reinterpret_cast<const char *>(pem_data), pem_length);
    size_t begin = pem.find(PEM_BEGIN);
    size_t end   = pem.find(PEM_END);
    if ((begin == std::string::npos) || (end == std::string::npos) || (end <= begin))
      return false;
    begin += sizeof(PEM_BEGIN) - 1;
    std::vector<uint8_t> der;
    uint32_t value = 0;
    int bits = 0;
    for (size_t i = begin; i < end; i++)
    {
      char c = pem[i];
      if ((c == '\r') || (c == '\n') || (c == ' ') || (c == '\t'))
        continue;
      if (c == '=')
        break;
      const char *p = strchr (BASE64, c);
      if (p == nullptr)
        return false;
      value = (value << 6) | (uint32_t)(p - BASE64);
      bits += 6;
      if (bits >= 8)
      {
        bits -= 8;
        der.push_back((value >> bits) & 0xFF);
      }
    }
    // Fixed DER size and structure.
    static constexpr uint8_t DER_HEADER[] = {0x30, 0x77, 0x02, 0x01, 0x01, 0x04, 0x20};
    static constexpr uint8_t DER_TRAILER[] = {0xA0, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07, 0xA1, 0x44, 0x03, 0x42, 0x00};
    if ((der.size() != 121) || (memcmp (der.data(), DER_HEADER, sizeof(DER_HEADER)) != 0) || (memcmp (&der[39], DER_TRAILER, sizeof(DER_TRAILER)) != 0) || (der[56] != 0x04))
    {
      LOG_ERROR("Invalid P-256 EC private key DER");
      return false;
    }
    memcpy(private_key.data(), &der[7], private_key.size());
    return true;
  }
  /*
   * This will create a new private key, public key
   * and generates the key_id
   *
   * @return int result code 0 for successful
   */
  int Client::createPrivateKey()
  {
    // Remove any previously generated PSA key.
    if (crypto_context_.private_key != PSA_KEY_ID_NULL)
    {
      psa_destroy_key (crypto_context_.private_key);
      crypto_context_.private_key = PSA_KEY_ID_NULL;
    }
    crypto_context_.initialised = false;
    psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type (&attributes, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
    psa_set_key_bits (&attributes, 256);
    psa_set_key_usage_flags (&attributes, PSA_KEY_USAGE_EXPORT | PSA_KEY_USAGE_DERIVE);
    psa_set_key_algorithm (&attributes, PSA_ALG_ECDH);
    int status = psa_generate_key (&attributes, &crypto_context_.private_key);
    if (status != PSA_SUCCESS)
    {
      LOG_ERROR ("[PSA] key generation failed: %d", status);
      return TeslaBLE_Status_E_ERROR_INTERNAL;
    }
    crypto_context_.initialised = true;
    psa_reset_key_attributes(&attributes);
    // Both sessions use the same identity key.
    session_vcsec_->setPrivateKeyId(crypto_context_.private_key);
    session_infotainment_->setPrivateKeyId(crypto_context_.private_key);
    return this->generatePublicKey();
  }
  int Client::loadPrivateKey(const uint8_t *private_key_buffer,
                             size_t private_key_length)
  {
    // PSA should already have been initialised once using psa_crypto_init().
    // Decode the existing PEM private key.
    std::array<uint8_t, 32> private_key;
    if (!extract_p256_private_key (private_key_buffer, private_key_length, private_key))
    {
      LOG_ERROR ("Failed to extract P-256 private key from PEM");
      return TeslaBLE_Status_E_ERROR_INTERNAL;
    }
    // Remove any previously imported PSA key.
    if (crypto_context_.private_key != PSA_KEY_ID_NULL)
    {
      psa_destroy_key(crypto_context_.private_key);
      crypto_context_.private_key = PSA_KEY_ID_NULL;
    }
    crypto_context_.initialised = false;
    // Configure the PSA key attributes.
    psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type (&attributes, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
    psa_set_key_bits (&attributes, 256);
    psa_set_key_usage_flags (&attributes, PSA_KEY_USAGE_DERIVE | PSA_KEY_USAGE_EXPORT);
    psa_set_key_algorithm (&attributes, PSA_ALG_ECDH);
    // Import the existing private key into PSA.
    psa_status_t status = psa_import_key (&attributes, private_key.data(), private_key.size(), &crypto_context_.private_key);
    psa_reset_key_attributes (&attributes);
    if (status != PSA_SUCCESS)
    {
      LOG_ERROR ("PSA private key import failed: %d", status);
      return TeslaBLE_Status_E_ERROR_INTERNAL;
    }
    crypto_context_.initialised = true;
    // Give both Tesla sessions access to the same identity key.
    session_vcsec_->setPrivateKeyId (crypto_context_.private_key);
    session_infotainment_->setPrivateKeyId (crypto_context_.private_key);
    return this->generatePublicKey();
  }
  int Client::getPrivateKey(pb_byte_t *output_buffer, size_t output_buffer_length, size_t *output_length)
  {
    if ((output_buffer == nullptr) || (output_length == nullptr) || (!crypto_context_.initialised) || (crypto_context_.private_key == PSA_KEY_ID_NULL))
    {
      LOG_ERROR ("Private key is not initialised or output is invalid");
      return TeslaBLE_Status_E_ERROR_INTERNAL;
    }
    uint8_t private_key[32];
    uint8_t public_key[65];
    size_t private_length = 0;
    size_t public_length = 0;
    psa_status_t status = psa_export_key (crypto_context_.private_key, private_key, sizeof(private_key), &private_length);
    if ((status != PSA_SUCCESS) || (private_length != sizeof(private_key)))
    {
      LOG_ERROR ("Failed to export private key: %d", (int) status);
      return TeslaBLE_Status_E_ERROR_INTERNAL;
    }
    status = psa_export_public_key (crypto_context_.private_key, public_key, sizeof(public_key), &public_length);
    if ((status != PSA_SUCCESS) || (public_length != sizeof(public_key)) || (public_key[0] != 0x04))
    {
      LOG_ERROR ("Failed to export public key: %d", (int) status);
      return TeslaBLE_Status_E_ERROR_INTERNAL;
    }
    // Fixed SEC1 DER structure for P-256.
    // Fixed SEC1 DER structure for P-256.
    static const uint8_t DER_HEADER[]  = {0x30, 0x77, 0x02, 0x01, 0x01, 0x04, 0x20};
    static const uint8_t DER_TRAILER[] = {0xA0, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07, 0xA1, 0x44, 0x03, 0x42, 0x00};
    uint8_t der[121];
    memcpy (&der[0],  DER_HEADER,  sizeof(DER_HEADER));    // bytes 0..6
    memcpy (&der[7],  private_key, sizeof(private_key));   // bytes 7..38
    memcpy (&der[39], DER_TRAILER, sizeof(DER_TRAILER));   // bytes 39..55
    memcpy (&der[56], public_key,  sizeof(public_key));    // bytes 56..120
    static constexpr char base64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string pem = "-----BEGIN EC PRIVATE KEY-----\n";
    for (size_t i = 0; i < sizeof(der); i += 3)
    {
      uint32_t value = ((uint32_t) der[i] << 16);
      if ((i + 1) < sizeof(der))
        value |= ((uint32_t) der[i + 1] << 8);
      if ((i + 2) < sizeof(der))
        value |= der[i + 2];
      pem += base64[(value >> 18) & 0x3F];
      pem += base64[(value >> 12) & 0x3F];
      pem += ((i + 1) < sizeof(der)) ? base64[(value >> 6) & 0x3F] : '=';
      pem += ((i + 2) < sizeof(der)) ? base64[value & 0x3F] : '=';
      if (((i + 3) % 48) == 0)
        pem += '\n';
    }
    if ((sizeof(der) % 48) != 0)
       pem += '\n';
    pem += "-----END EC PRIVATE KEY-----\n";
    if ((pem.size() + 1) > output_buffer_length)
    {
      LOG_ERROR("Output buffer too small for private key PEM");
      return TeslaBLE_Status_E_ERROR_INTERNAL;
    }
    memcpy(output_buffer, pem.c_str(), pem.size() + 1);
    *output_length = pem.size() + 1;
    return TeslaBLE_Status_E_OK;
  }
  int Client::getPublicKey(pb_byte_t *output_buffer, size_t output_buffer_length)
  {
    if (this->public_key_size_ <= output_buffer_length)
    {
      memcpy(output_buffer, this->public_key_, this->public_key_size_);
      return this->public_key_size_;
    }
    return 0;
  }
  int Client::generatePublicKey()
  {
    if ((!crypto_context_.initialised) || (crypto_context_.private_key == PSA_KEY_ID_NULL))
    {
      LOG_ERROR ("PSA private key is not initialised");
      return TeslaBLE_Status_E_ERROR_INTERNAL;
    }
    psa_status_t status = psa_export_public_key(crypto_context_.private_key, this->public_key_, sizeof(this->public_key_), &this->public_key_size_);
    if (status != PSA_SUCCESS)
    {
      LOG_ERROR("PSA public key export failed: %d", (int)status);
      return TeslaBLE_Status_E_ERROR_INTERNAL;
    }
    if ((this->public_key_size_ != 65) || (this->public_key_[0] != 0x04))
    {
      LOG_ERROR("Unexpected public key size: %u", (unsigned int)this->public_key_size_);
      return TeslaBLE_Status_E_ERROR_INTERNAL;
    }
    return this->GenerateKeyId();
  }
  int Client::GenerateKeyId()
  {
    size_t hash_length = 0;
    pb_byte_t buffer[20];
    psa_status_t status = psa_hash_compute (PSA_ALG_SHA_1, this->public_key_, this->public_key_size_, buffer, sizeof(buffer), &hash_length);
    if ((status != PSA_SUCCESS) || (hash_length != sizeof(buffer)))
    {
      LOG_ERROR ("PSA SHA1 KeyId hash error: %d", (int)status);
      return TeslaBLE_Status_E_ERROR_INTERNAL;
    }
    // we only need the first 4 bytes
    memcpy (this->public_key_id_, buffer, 4);
    return TeslaBLE_Status_E_OK;
  }
    /*
   * This inserts the size of the message into the first two bytes of the message
   *
   * @param input_buffer_length Size of the input buffer
   * @param output_buffer Pointer to the output buffer
   * @param output_length Pointer to size_t that will store the written length
   */
  void Client::insertLength (size_t input_buffer_length,
                             pb_byte_t* output_buffer,
                             size_t* output_length)
  {
    output_buffer[0] = input_buffer_length >> 8;
    output_buffer[1] = input_buffer_length & 0xFF;
    *output_length = input_buffer_length + 2;
    if (*output_length > UniversalMessage_RoutableMessage_size) {
        LOG_ERROR ("[insertLength] Output length too long **********************: %zu", *output_length);
    }
  }

  /*
   * This will build the message need to whitelist
   * the public key in the car.
   * Beware that the car does not show any signs of that
   * interaction before you tab your keyboard on the reader
   *
   * @param input_buffer Pointer to the input buffer
   * @param input_buffer_length Size of the input buffer
   * @param output_buffer Pointer to the output buffer
   * @param output_length Pointer to size_t that will store the written length
   * @return int result code 0 for successful
   */
  int Client::buildWhiteListMessage(Keys_Role role,
                                    VCSEC_KeyFormFactor form_factor,
                                    pb_byte_t *output_buffer,
                                    size_t *output_length)
  {
    // printf("Building whitelist message\n");
    if ((!crypto_context_.initialised) || (crypto_context_.private_key == PSA_KEY_ID_NULL))
    {
      LOG_ERROR("[buildWhiteListMessage] Private key is not initialized");
      return TeslaBLE_Status_E_ERROR_PRIVATE_KEY_NOT_INITIALIZED;
    }
    unsigned_message_                   = VCSEC_UnsignedMessage_init_default;
    unsigned_message_.which_sub_message = VCSEC_UnsignedMessage_WhitelistOperation_tag;
    // Initialize WhitelistOperation before setting nested fields, otherwise the init_default assignment overwrites the PermissionChange data.
    unsigned_message_.sub_message.WhitelistOperation                                                                      = VCSEC_WhitelistOperation_init_default;
    unsigned_message_.sub_message.WhitelistOperation.has_metadataForKey                                                   = true;
    unsigned_message_.sub_message.WhitelistOperation.metadataForKey.keyFormFactor                                         = form_factor;
    unsigned_message_.sub_message.WhitelistOperation.which_sub_message                                                    = VCSEC_WhitelistOperation_addKeyToWhitelistAndAddPermissions_tag;
    unsigned_message_.sub_message.WhitelistOperation.sub_message.addKeyToWhitelistAndAddPermissions                       = VCSEC_PermissionChange_init_default;
    unsigned_message_.sub_message.WhitelistOperation.sub_message.addKeyToWhitelistAndAddPermissions.has_key               = true;
    memcpy(unsigned_message_.sub_message.WhitelistOperation.sub_message.addKeyToWhitelistAndAddPermissions.key.PublicKeyRaw.bytes, this->public_key_, this->public_key_size_);
    unsigned_message_.sub_message.WhitelistOperation.sub_message.addKeyToWhitelistAndAddPermissions.key.PublicKeyRaw.size = this->public_key_size_;
    unsigned_message_.sub_message.WhitelistOperation.sub_message.addKeyToWhitelistAndAddPermissions.keyRole               = role;
    // printf("Encoding whitelist message\n");
    static pb_byte_t payload_buffer[VCSEC_UnsignedMessage_size];
    size_t payload_length;
    int return_code = pb_encode_fields(payload_buffer, &payload_length, VCSEC_UnsignedMessage_fields, &unsigned_message_);
    if (return_code != 0)
    {
      LOG_ERROR("Failed to encode whitelist message");
      return TeslaBLE_Status_E_ERROR_PB_ENCODING;
    }
    // printf("Building VCSEC to VCSEC message\n");
    static VCSEC_ToVCSECMessage vcsec_message               = VCSEC_ToVCSECMessage_init_default;
    vcsec_message.signedMessage                             = VCSEC_SignedMessage_init_default;
    vcsec_message.has_signedMessage                         = true;
    vcsec_message.signedMessage.signatureType               = VCSEC_SignatureType_SIGNATURE_TYPE_PRESENT_KEY;
    memcpy(vcsec_message.signedMessage.protobufMessageAsBytes.bytes, payload_buffer, payload_length);
    vcsec_message.signedMessage.protobufMessageAsBytes.size = payload_length;

    size_t vcsec_encode_buffer_size;
    return_code = pb_encode_fields(output_buffer+2, &vcsec_encode_buffer_size, VCSEC_ToVCSECMessage_fields, &vcsec_message);
    if (return_code != 0)
    {
      LOG_ERROR("[buildWhiteListMessage] Failed to encode VCSEC to VCSEC message");
      return TeslaBLE_Status_E_ERROR_PB_ENCODING;
    }
    this->insertLength(vcsec_encode_buffer_size, output_buffer, output_length);
    return TeslaBLE_Status_E_OK;
  }

  /*
   * This will parse the incoming message
   *
   * @param input_buffer Pointer to the input buffer
   * @param input_buffer_length Size of the input buffer
   * @param output_message Pointer to the output message
   * @return int result code 0 for successful
   */
  int Client::parseFromVCSECMessage(const UniversalMessage_RoutableMessage_protobuf_message_as_bytes_t *input_buffer,
                                    VCSEC_FromVCSECMessage *output_message)
  {
  return decodeProtoBuffer (input_buffer->bytes, input_buffer->size, VCSEC_FromVCSECMessage_fields, output_message, "parseFromVCSECMessage");
  }

  int Client::parseVCSECInformationRequest(const UniversalMessage_RoutableMessage_protobuf_message_as_bytes_t *input_buffer,
                                           VCSEC_InformationRequest *output)
  {
    return decodeProtoBuffer (input_buffer->bytes, input_buffer->size, VCSEC_InformationRequest_fields, output, "parseVCSECInformationRequest");
  }

  /*
   * This will parse the incoming message
   *
   * @param input_buffer Pointer to the input buffer
   * @param input_buffer_length Size of the input buffer
   * @param output_message Pointer to the output message
   * @return int result code 0 for successful
   */

  int Client::parseUniversalMessage(pb_byte_t *input_buffer,
                                    size_t input_buffer_length,
                                    UniversalMessage_RoutableMessage *output)
  {
    LOG_INFO ("[parseUniversalMessage] Entering at version 2026.12.2-dev %s", TAG);
    return decodeProtoBuffer (input_buffer, input_buffer_length, UniversalMessage_RoutableMessage_fields, output, "parseUniversalMessage");
  }

  int Client::parseUniversalMessageBLE(pb_byte_t *input_buffer,
                                       size_t input_buffer_length,
                                       UniversalMessage_RoutableMessage *output)
  {
    if (input_buffer_length < 2)
    {
      LOG_ERROR("[parseUniversalMessageBLE] BLE Message too short");
      return TeslaBLE_Status_E_ERROR_PB_DECODING;
    }
    return parseUniversalMessage(input_buffer + 2, input_buffer_length - 2, output);
  }

  int Client::parsePayloadSessionInfo(const UniversalMessage_RoutableMessage_session_info_t *input_buffer,
                                      Signatures_SessionInfo *output)
  {
    return decodeProtoBuffer (input_buffer->bytes, input_buffer->size, Signatures_SessionInfo_fields, output, "parsePayloadSessionInfo");
  }
/* Doesn't seem to be used
  int Client::parsePayloadUnsignedMessage(UniversalMessage_RoutableMessage_protobuf_message_as_bytes_t *input_buffer,
                                          VCSEC_UnsignedMessage *output)
  {
    pb_istream_t stream = pb_istream_from_buffer(input_buffer->bytes, input_buffer->size);
    bool status = pb_decode(&stream, VCSEC_UnsignedMessage_fields, output);
    if (!status)
    {
      LOG_ERROR("[parsePayloadUnsignedMessage] Decoding failed: %s", PB_GET_ERROR(&stream));
      return TeslaBLE_Status_E_ERROR_PB_DECODING;
    }

    return 0;
  }
*/
  int Client::parsePayloadCarServerResponse (const UniversalMessage_RoutableMessage_protobuf_message_as_bytes_t *input_buffer,
                                             Signatures_SignatureData                                           *signature_data,
                                             pb_size_t                                                           which_sub_sigData,
                                             UniversalMessage_MessageFault_E                                     signed_message_fault,
                                             CarServer_Response                                                 *output,
                                             uint32_t                                                            flags)
  {
    // If encrypted, decrypt the payload
    if (which_sub_sigData != 0)
    {
      switch (signature_data->which_sig_type)
      {
        case Signatures_SignatureData_AES_GCM_Response_data_tag:
        {
          LOG_DEBUG("AES_GCM_Response_data found in signature_data");
          auto session = this->getPeer(UniversalMessage_Domain_DOMAIN_INFOTAINMENT);
          if (!session->isInitialized())
          {
            LOG_ERROR("Session not initialized");
            return TeslaBLE_Status_E_ERROR_INVALID_SESSION;
          }
          esp_log_level_set(TAG, ESP_LOG_INFO);
          ESP_LOG_BUFFER_HEXDUMP (TAG, input_buffer->bytes, input_buffer->size, ESP_LOG_DEBUG);
          static UniversalMessage_RoutableMessage_protobuf_message_as_bytes_t decrypt_buffer;
          size_t decrypt_length;
          int return_code = session->DecryptResponse(
              input_buffer->bytes,
              input_buffer->size,
              signature_data->sig_type.AES_GCM_Response_data.nonce,
              signature_data->sig_type.AES_GCM_Response_data.tag,
              this->last_request_hash_,
              this->last_request_hash_length_,
              flags,
              signed_message_fault,
              decrypt_buffer.bytes,
              sizeof(decrypt_buffer.bytes),
              &decrypt_length,
              signature_data->sig_type.AES_GCM_Response_data.counter);
          if (return_code != TeslaBLE_Status_E_OK)
          {
            LOG_ERROR("[parsePayloadCarServerResponse] Failed to decrypt response");
            return TeslaBLE_Status_E_ERROR_DECRYPT;
          }
          // Decompress the response if it's compressed
LOG_INFO ("[parsePayloadCarServerResponse] Before trying to decompress, size = %u", (unsigned) decrypt_length);
          static constexpr uint32_t FLAG_COMPRESSED_ZLIB = 1u << 3;
          const pb_byte_t *data = decrypt_buffer.bytes;
          size_t data_len       = decrypt_length;
          static pb_byte_t inflated[1024];
          if (flags & FLAG_COMPRESSED_ZLIB)
          {
LOG_INFO ("[parsePayloadCarServerResponse] Response is compressed");
            auto *d = static_cast<tinfl_decompressor *>(malloc(sizeof(tinfl_decompressor)));   // ~11 KB, freed below
            if (d == nullptr)
            {
              LOG_ERROR("[parsePayloadCarServerResponse] No memory for inflate");
              return TeslaBLE_Status_E_ERROR_INTERNAL;
            }
            tinfl_init(d);
            size_t in_bytes  = data_len;
            size_t out_bytes = sizeof(inflated);
            tinfl_status st  = tinfl_decompress (d, data, &in_bytes, inflated, inflated, &out_bytes, TINFL_FLAG_PARSE_ZLIB_HEADER | TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF);
            free(d);
            if (st != TINFL_STATUS_DONE)
            {
              LOG_ERROR("[parsePayloadCarServerResponse] zlib inflate failed (%d)", (int)st);
              return TeslaBLE_Status_E_ERROR_PB_DECODING;
            }
LOG_INFO ("[parsePayloadCarServerResponse] Decompressed size = %u", (unsigned) out_bytes);
            data = inflated;
            data_len = out_bytes;
          }
          // Set the size of the decrypted buffer
//          decrypt_buffer.size = decrypt_length;   // size of what is actually in decrypt_buffer
          ESP_LOG_BUFFER_HEXDUMP (TAG, data, data_len, ESP_LOG_DEBUG);
          pb_istream_t stream = pb_istream_from_buffer (data, data_len);
          if (!pb_decode(&stream, CarServer_Response_fields, output))
          {
            LOG_ERROR("[parsePayloadCarServerResponse-1] Decoding failed: %s", PB_GET_ERROR(&stream));
            return TeslaBLE_Status_E_ERROR_PB_DECODING;
          }
          if (stream.bytes_left != 0)   // detect malformed messages
            LOG_WARNING("[parsePayloadCarServerResponse-1] Decode warning: %d extra bytes remaining", (int)stream.bytes_left);
          break;
        }
        default:
          LOG_DEBUG("No AES_GCM_Response_data found in signature_data");
          return TeslaBLE_Status_E_ERROR_DECRYPT;
      }
    }
    else
    {
      return decodeProtoBuffer (input_buffer->bytes, input_buffer->size, CarServer_Response_fields, output, "parsePayloadCarServerResponse");
    }
    return TeslaBLE_Status_E_OK;
  }

  int Client::buildUniversalMessageWithPayload(const pb_byte_t         *payload,
                                               size_t                   payload_length,
                                               UniversalMessage_Domain  domain,
                                               pb_byte_t               *output_buffer,
                                               size_t                  *output_length,
                                               bool                     encryptPayload,
                                               uint32_t                 extra_flags)
  {
    universal_message_                                       = UniversalMessage_RoutableMessage_init_default;
    universal_message_.to_destination                        = UniversalMessage_Destination_init_default;
    universal_message_.to_destination.which_sub_destination  = UniversalMessage_Destination_domain_tag;
    universal_message_.to_destination.sub_destination.domain = domain;
    universal_message_.has_to_destination                    = true;
    LOG_DEBUG("Building message for domain: %d", domain);
    auto session = this->getPeer(domain);
    session->incrementCounter();
    universal_message_.from_destination                                      = UniversalMessage_Destination_init_default;
    universal_message_.from_destination.which_sub_destination                = UniversalMessage_Destination_routing_address_tag;
    memcpy(universal_message_.from_destination.sub_destination.routing_address.bytes, this->connectionID, sizeof(this->connectionID));
    universal_message_.from_destination.sub_destination.routing_address.size = sizeof(this->connectionID);
    universal_message_.has_from_destination                                  = true;
    universal_message_.which_payload                                         = UniversalMessage_RoutableMessage_protobuf_message_as_bytes_tag;
    /*
     * The flags field is a bit mask of `universal_message.Flags` values. Vehicles authenticate this value, but ignore unrecognized bits.
     * Clients should always set the `FLAG_ENCRYPT_RESPONSE` bit which instructs vehicles with compatible firmware (2024.38+) to encrypt the response.
     */
    universal_message_.flags = (1 << UniversalMessage_Flags_FLAG_ENCRYPT_RESPONSE) | extra_flags;
    if (encryptPayload)
    {
      if (!session->isInitialized())
      {
        LOG_ERROR("Session not initialized");
        return TeslaBLE_Status_E_ERROR_INVALID_SESSION;
      }

      pb_byte_t signature[16]; // AES-GCM tag
      static pb_byte_t encrypted_payload[100];
//std::array<uint8_t, UniversalMessage_RoutableMessage_size> encrypted_payload;
      size_t encrypted_output_length = 0;
      uint32_t expires_at = session->generateExpiresAt(5);
      const pb_byte_t *epoch = session->getEpoch();

      // Construct AD buffer for encryption
      static pb_byte_t ad_buffer[128];
      size_t ad_buffer_length = 0;
      session->ConstructADBuffer(
          Signatures_SignatureType_SIGNATURE_TYPE_AES_GCM_PERSONALIZED,
          this->VIN,
          expires_at,
          ad_buffer,
          &ad_buffer_length,
          universal_message_.flags
      );
      // Generate nonce and encrypt payload
      pb_byte_t nonce[12];
      int return_code = session->Encrypt(
          payload,
          payload_length,
          encrypted_payload,
          sizeof(encrypted_payload),
          &encrypted_output_length,
          signature, // This will contain the AES-GCM tag
          ad_buffer,
          ad_buffer_length,
          nonce);
      if (return_code != TeslaBLE_Status_E_OK)
      {
        LOG_ERROR("Failed to encrypt payload");
        return TeslaBLE_Status_E_ERROR_ENCRYPT;
      }
      // Set encrypted payload
      memcpy(universal_message_.payload.protobuf_message_as_bytes.bytes, encrypted_payload, encrypted_output_length);
      universal_message_.payload.protobuf_message_as_bytes.size = encrypted_output_length;
      // Prepare signature data
      // Set signer identity (public key)
      universal_message_.sub_sigData.signature_data                                               = Signatures_SignatureData_init_default;
      universal_message_.sub_sigData.signature_data.signer_identity                               = Signatures_KeyIdentity_init_default;
      universal_message_.sub_sigData.signature_data.signer_identity.which_identity_type           = Signatures_KeyIdentity_public_key_tag;
      memcpy(universal_message_.sub_sigData.signature_data.signer_identity.identity_type.public_key.bytes, this->public_key_, this->public_key_size_);
      universal_message_.sub_sigData.signature_data.signer_identity.identity_type.public_key.size = this->public_key_size_;
      universal_message_.sub_sigData.signature_data.has_signer_identity                           = true;
      // Set AES-GCM signature data
      universal_message_.sub_sigData.signature_data.which_sig_type                                = Signatures_SignatureData_AES_GCM_Personalized_data_tag;
      universal_message_.sub_sigData.signature_data.sig_type.AES_GCM_Personalized_data.counter    = session->getCounter();
      universal_message_.sub_sigData.signature_data.sig_type.AES_GCM_Personalized_data.expires_at = expires_at;
      memcpy(universal_message_.sub_sigData.signature_data.sig_type.AES_GCM_Personalized_data.nonce, nonce, sizeof nonce);
      memcpy(universal_message_.sub_sigData.signature_data.sig_type.AES_GCM_Personalized_data.epoch, epoch, 16);
      memcpy(universal_message_.sub_sigData.signature_data.sig_type.AES_GCM_Personalized_data.tag, signature, sizeof signature);
      // After storing the signature/tag, construct and store request hash for later use in decrypting responses
      pb_byte_t request_hash[17]; // Max size: 1 byte type + 16 bytes tag
      size_t request_hash_length;
      return_code = session->ConstructRequestHash(
          Signatures_SignatureType_SIGNATURE_TYPE_AES_GCM_PERSONALIZED,
          signature, // The tag we just generated
          sizeof(signature),
          request_hash,
          &request_hash_length);
      if (return_code != TeslaBLE_Status_E_OK)
      {
          LOG_ERROR("Failed to construct request hash");
          return return_code;
      }
      // Store the request hash for later use
      memcpy(this->last_request_hash_, request_hash, request_hash_length);
      this->last_request_hash_length_ = request_hash_length;
      // Store the tag for later use in request hash construction
      memcpy(this->last_request_tag_, signature, sizeof(signature));
      this->last_request_type_ = Signatures_SignatureType_SIGNATURE_TYPE_AES_GCM_PERSONALIZED;
      universal_message_.which_sub_sigData = UniversalMessage_RoutableMessage_signature_data_tag;
    }
    else
    {
      memcpy(universal_message_.payload.protobuf_message_as_bytes.bytes, payload, payload_length);
      universal_message_.payload.protobuf_message_as_bytes.size = payload_length;
    }
    for (int i = 0; i < sizeof(universal_message_.uuid.bytes); i++)
    {
      universal_message_.uuid.bytes[i] = rand() % 256;
    }
    universal_message_.uuid.size = sizeof (universal_message_.uuid.bytes);
    int rc = pb_encode_fields(output_buffer, output_length, UniversalMessage_RoutableMessage_fields, &universal_message_);
    if (rc != 0)
    {
      LOG_ERROR("[buildUniversalMessageWithPayload] Failed to encode universal message");
      return TeslaBLE_Status_E_ERROR_PB_ENCODING;
    }
    return TeslaBLE_Status_E_OK;
  }

  /*
   * This build the message to ask the car for his
   * ephemeral public key
   *
   * @param output_buffer Pointer to the output buffer
   * @param output_length Size of the output buffer
   * @return int result code 0 for successful
   */
  int Client::buildSessionInfoRequestMessage(UniversalMessage_Domain domain,
                                             pb_byte_t *output_buffer,
                                             size_t *output_length)
  {
    universal_message_                                        = UniversalMessage_RoutableMessage_init_default;
    //Reuse destination rather than have different ones for from and to
    universal_message_.to_destination                         = UniversalMessage_Destination_init_default;
    universal_message_.to_destination.which_sub_destination   = UniversalMessage_Destination_domain_tag;
    universal_message_.to_destination.sub_destination.domain  = domain;
    universal_message_.has_to_destination                     = true;

    universal_message_.from_destination                                      = UniversalMessage_Destination_init_default;
    universal_message_.from_destination.which_sub_destination                = UniversalMessage_Destination_routing_address_tag;
    memcpy(universal_message_.from_destination.sub_destination.routing_address.bytes, this->connectionID, sizeof(this->connectionID));
    universal_message_.from_destination.sub_destination.routing_address.size = sizeof(this->connectionID);
    universal_message_.has_from_destination                                  = true;

    universal_message_.which_payload                                = UniversalMessage_RoutableMessage_session_info_request_tag;
    universal_message_.payload.session_info_request                 = UniversalMessage_SessionInfoRequest_init_default;
    memcpy(universal_message_.payload.session_info_request.public_key.bytes, this->public_key_, this->public_key_size_);
    universal_message_.payload.session_info_request.public_key.size = this->public_key_size_;

    // generate unique uuid for the request
    // random 16 bytes using rand()
    for (int i = 0; i < sizeof(universal_message_.uuid.bytes); i++)
    {
      universal_message_.uuid.bytes[i] = rand() % 256;
    }
    universal_message_.uuid.size = sizeof (universal_message_.uuid.bytes);
    size_t universal_encode_buffer_size = UniversalMessage_RoutableMessage_size;
    int rc = pb_encode_fields(output_buffer + 2, &universal_encode_buffer_size, UniversalMessage_RoutableMessage_fields, &universal_message_);
    if (rc != 0)
    {
      LOG_ERROR("[buildSessionInfoRequest] Failed to encode universal message");
      return TeslaBLE_Status_E_ERROR_PB_ENCODING;
    }
    this->insertLength(universal_encode_buffer_size, output_buffer, output_length);
    return TeslaBLE_Status_E_OK;
  }

  /*
   * This will build an unsigned message
   *
   * @param message Pointer to the message
   * @param output_buffer Pointer to the output buffer
   * @param output_length Size of the output buffer
   * @return int result code 0 for successful
   */
  int Client::buildUnsignedMessagePayload(VCSEC_UnsignedMessage *message,
                                          pb_byte_t *output_buffer,
                                          size_t *output_length,
                                          bool encryptPayload)
  {
    static pb_byte_t payload_buffer[VCSEC_UnsignedMessage_size];
    size_t payload_length;
    // printf("message: %p\n", message);
    // printf("message.which_sub_message: %d\n", message->which_sub_message);
    int return_code = pb_encode_fields(payload_buffer, &payload_length, VCSEC_UnsignedMessage_fields, message);
    if (return_code != 0)
    {
      LOG_ERROR("[buildUnsignedMessagePayload] Failed to encode unsigned message");
      return TeslaBLE_Status_E_ERROR_PB_ENCODING;
    }
    // build universal message
    size_t ubuffer_size = UniversalMessage_RoutableMessage_size;
    return_code = this->buildUniversalMessageWithPayload(payload_buffer, payload_length, UniversalMessage_Domain_DOMAIN_VEHICLE_SECURITY,
                  output_buffer+2, &ubuffer_size, encryptPayload);
    if (return_code != TeslaBLE_Status_E_OK)
    {
      LOG_ERROR("[buildUnsignedMessagePayload] Failed to buildUniversalMessageWithPayload");
      return return_code;
    }
  	this->insertLength(ubuffer_size, output_buffer, output_length);
    return TeslaBLE_Status_E_OK;
  }

  int Client::buildKeySummary(pb_byte_t *output_buffer,
                              size_t *output_length)
  {
    unsigned_message_                                                       = VCSEC_UnsignedMessage_init_default;
    unsigned_message_.which_sub_message                                     = VCSEC_UnsignedMessage_InformationRequest_tag;
    unsigned_message_.sub_message.InformationRequest                        = VCSEC_InformationRequest_init_default;
    unsigned_message_.sub_message.InformationRequest.informationRequestType = VCSEC_InformationRequestType_INFORMATION_REQUEST_TYPE_GET_WHITELIST_INFO;

    int status = this->buildUnsignedMessagePayload (&unsigned_message_, output_buffer, output_length, false);
    if (status != TeslaBLE_Status_E_OK)
    {
      LOG_ERROR("[buildKeySummary] Failed to build unsigned message\n");
      return status;
    }
    return TeslaBLE_Status_E_OK;
  }

  int Client::buildCarServerActionPayload(CarServer_Action *action,
                                          pb_byte_t *output_buffer,
                                          size_t *output_length)
  {
    static pb_byte_t payload_buffer[UniversalMessage_RoutableMessage_size];
    size_t payload_length = 0;
    int return_code = pb_encode_fields(payload_buffer, &payload_length, CarServer_Action_fields, action);
//    ESP_LOG_BUFFER_HEXDUMP (TAG, payload_buffer, payload_length, ESP_LOG_DEBUG);
    if (return_code != 0)
    {
      LOG_ERROR("[buildCarServerActionPayload] Failed to encode car action message");
      return TeslaBLE_Status_E_ERROR_PB_ENCODING;
    }
    // build universal message
    size_t ubuffer_size = UniversalMessage_RoutableMessage_size;
    static constexpr uint32_t FLAG_SUPPORTS_COMPRESSION_ZLIB = 1u << 4;
    const bool is_get = (action->which_action_msg == CarServer_Action_vehicleAction_tag) &&
                        (action->action_msg.vehicleAction.which_vehicle_action_msg == CarServer_VehicleAction_getVehicleData_tag);
    // Ask for data request messages to be compressed if configured in user's yaml
    const uint32_t compression_flags = ((is_get) && (compression_mode_ == CompressionMode::ZLIB)) ? FLAG_SUPPORTS_COMPRESSION_ZLIB : 0;
    return_code = this->buildUniversalMessageWithPayload (payload_buffer, payload_length, UniversalMessage_Domain_DOMAIN_INFOTAINMENT, output_buffer+2, &ubuffer_size, true, compression_flags);
    if (return_code != TeslaBLE_Status_E_OK)
    {
      LOG_ERROR("[buildCarServerActionPayload] Failed to build car action message");       
      return return_code;
    }
  	this->insertLength(ubuffer_size, output_buffer, output_length);
    return TeslaBLE_Status_E_OK;
  }

  /*/
   * This will build an carserver action message to for
   * example open the trunk
   *
   * @param message Pointer to the message
   * @param output_buffer Pointer to the output buffer
   * @param output_length Size of the output buffer
   * @return int result code 0 for successful
   */

  int Client::buildCarServerActionMessage(const CarServer_VehicleAction *vehicle_action,
                                          pb_byte_t *output_buffer,
                                          size_t *output_length)
  {
    action_message_                          = CarServer_Action_init_default;
    action_message_.which_action_msg         = CarServer_Action_vehicleAction_tag;
    action_message_.action_msg.vehicleAction = *vehicle_action;
    int status = this->buildCarServerActionPayload(&action_message_, output_buffer, output_length);
    if (status != TeslaBLE_Status_E_OK)
    {
      LOG_ERROR("Failed to build car action message");
      return status;
    }
    return TeslaBLE_Status_E_OK;
  }

  int Client::buildVCSECActionMessage(const VCSEC_RKEAction_E action,
                                      pb_byte_t *output_buffer,
                                      size_t *output_length)
  {
    unsigned_message_                       = VCSEC_UnsignedMessage_init_default;
    unsigned_message_.which_sub_message     = VCSEC_UnsignedMessage_RKEAction_tag;
    unsigned_message_.sub_message.RKEAction = action;
    int status = this->buildUnsignedMessagePayload (&unsigned_message_, output_buffer, output_length, true);
    if (status != TeslaBLE_Status_E_OK)
    {
      LOG_ERROR("Failed to build unsigned message");
      return status;
    }
    return TeslaBLE_Status_E_OK;
  }

  int Client::buildVCSECClosureMoveRequestMessage (const VCSEC_ClosureMoveRequest& request,
                                                   pb_byte_t *output_buffer,
                                                   size_t *output_length)
  {
    unsigned_message_                                = VCSEC_UnsignedMessage_init_default;
    unsigned_message_.which_sub_message              = VCSEC_UnsignedMessage_closureMoveRequest_tag;
    unsigned_message_.sub_message.closureMoveRequest = request;
    int status = this->buildUnsignedMessagePayload (&unsigned_message_, output_buffer, output_length, true);
    if (status != TeslaBLE_Status_E_OK)
    {
      LOG_ERROR("Failed to build unsigned message");
      return status;
    }
    return TeslaBLE_Status_E_OK;
  }

  int Client::buildVCSECInformationRequestMessage(VCSEC_InformationRequestType request_type,
                                                  pb_byte_t *output_buffer,
                                                  size_t *output_length,
                                                  uint32_t key_slot)
  {
    unsigned_message_                                                       = VCSEC_UnsignedMessage_init_default;
    unsigned_message_.which_sub_message                                     = VCSEC_UnsignedMessage_InformationRequest_tag;
    unsigned_message_.sub_message.InformationRequest                        = VCSEC_InformationRequest_init_zero;
    unsigned_message_.sub_message.InformationRequest.informationRequestType = request_type;
    if (key_slot != 0xFFFFFFFF)
    {
      // printf("Adding key slot info");
      unsigned_message_.sub_message.InformationRequest.which_key = VCSEC_InformationRequest_slot_tag;
      unsigned_message_.sub_message.InformationRequest.key.slot  = key_slot;
    }
    int status = this->buildUnsignedMessagePayload (&unsigned_message_, output_buffer, output_length, false);
    if (status != TeslaBLE_Status_E_OK)
    {
      LOG_ERROR("Failed to build unsigned message");
      return status;
    }
    return TeslaBLE_Status_E_OK;
  }
} // namespace TeslaBLE
// #endif // MBEDTLS_CONFIG_FILE
