// https://github.com/platformio/platform-espressif32/issues/957
// specifically set when compiling with ESP-IDF

#include <chrono>
#include <pb.h>
#include <inttypes.h>
#include "psa/crypto.h"
//#include <mbedtls/gcm.h>
//#include <mbedtls/sha256.h>
#include "signatures.pb.h"
#include "peer.h"
#include "errors.h"

namespace TeslaBLE
{
  bool Peer::isInitialized() const
  {
    if (!this->isPrivateKeyInitialized())
    {
      LOG_ERROR("Private key is not initialized");
      return false;
    }
    if (!this->isValid())
    {
      LOG_ERROR("Session is not valid");
      return false;
    }
    if (!this->hasValidEpoch())
    {
      LOG_ERROR("Peer has invalid epoch");
      return false;
    }
    return true;
  }
  bool Peer::isPrivateKeyInitialized() const
  {
    return (private_key_id_ != PSA_KEY_ID_NULL);
  }
  bool Peer::hasValidEpoch() const
  {
    // make sure epoch is not all zeros
    for (int i = 0; i < 16; i++)
    {
      if (this->epoch_[i] != 0)
      {
        return true;
      }
    }
    LOG_ERROR("Epoch is empty");
    return false;
  }
  void Peer::setCounter(const uint32_t counter)
  {
    this->counter_ = counter;
  }
  void Peer::incrementCounter()
  {
    this->counter_++;
  }
  int Peer::setEpoch(const pb_byte_t *epoch)
  {
    memcpy(this->epoch_, epoch, 16);
    return 0;
  }
  const pb_byte_t *Peer::getEpoch() const
  {
    return this->epoch_;
  }
  uint32_t Peer::generateExpiresAt(int seconds) const
  {
    uint32_t expiresAt = std::chrono::system_clock::to_time_t(std::chrono::system_clock::now() + std::chrono::seconds(seconds)) - this->time_zero_;
    return expiresAt;
  }
/* Replacement when psa working
  int Peer::generateNonce(pb_byte_t *nonce) const
  {
    if (nonce == nullptr)
    {
      return -1;
    }
    psa_status_t status = psa_generate_random(nonce, 12);
    if (status != PSA_SUCCESS)
    {
      LOG_ERROR ("PSA random generation failed: %d", static_cast<int>(status));
      return -1;
    }
    return 0;
  }
*/
  void Peer::generateNonce(pb_byte_t *nonce) const
  {
    // random 12 bytes using rand()
    for (int i = 0; i < 12; i++)
    {
      nonce[i] = rand() % 256;
    }
  }
  void Peer::setTimeZero(const uint32_t time_zero)
  {
    this->time_zero_ = time_zero;
  }
  static psa_status_t import_shared_aes_key (
                                             const uint8_t *key,
                                             psa_key_id_t  *key_id)
  {
    psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attributes, PSA_KEY_TYPE_AES);
    psa_set_key_bits(&attributes, 128);
    psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_DECRYPT);
    psa_set_key_algorithm(&attributes, PSA_ALG_GCM);
    psa_status_t status = psa_import_key (&attributes, key, 16, key_id);
    psa_reset_key_attributes (&attributes);
    return status;
  }
  int Peer::loadTeslaKey(const uint8_t *public_key_buffer,
                         size_t public_key_size)
  {
    uint8_t psa_shared_secret[32];
    size_t psa_shared_secret_length = 0;
    uint8_t psa_shared_secret_sha1[20];
    size_t hash_length = 0;
    // Tesla's P-256 public key should be an uncompressed 65-byte point.
    if ((public_key_buffer == nullptr) || (public_key_size != 65) || (public_key_buffer[0] != 0x04))
    {
      LOG_ERROR ("Invalid Tesla public key");
      return 1;
    }
    if (private_key_id_ == PSA_KEY_ID_NULL)
    {
      LOG_ERROR ("PSA private key ID is not initialised");
      return 1;
    }
    LOG_DEBUG("Generating ECDH shared secret");
    // Calculate ECDH using our private key and Tesla's public key.
    psa_status_t status = psa_raw_key_agreement (PSA_ALG_ECDH, private_key_id_, public_key_buffer, public_key_size, psa_shared_secret, sizeof(psa_shared_secret), &psa_shared_secret_length);
    if (status != PSA_SUCCESS)
    {
      LOG_ERROR ("PSA ECDH failed: %d", static_cast<int>(status));
      return 1;
    }
    LOG_DEBUG("Hashing shared secret");
    // Hash the ECDH shared secret using SHA-1.
    status = psa_hash_compute (PSA_ALG_SHA_1, psa_shared_secret, psa_shared_secret_length, psa_shared_secret_sha1, sizeof(psa_shared_secret_sha1), &hash_length);
    if (status != PSA_SUCCESS)
    {
      LOG_ERROR ("PSA SHA-1 failed: %d", static_cast<int>(status));
      return 1;
    }
    if (hash_length != sizeof (psa_shared_secret_sha1))
    {
      LOG_ERROR("Unexpected SHA-1 output length: %u", static_cast<unsigned int>(hash_length));
      return 1;
    }
    // The Tesla protocol uses the first 16 bytes of the SHA-1 hash.
    memcpy (this->shared_secret_sha1_, psa_shared_secret_sha1, this->SHARED_KEY_SIZE_BYTES);
    this->setIsValid(true);
    LOG_DEBUG("ECDH shared secret successfully established");
    return 0;
  }
  int Peer::updateSession(Signatures_SessionInfo *session_info)
  {
    std::lock_guard<std::mutex> guard(this->update_mutex_);
    LOG_DEBUG("Updating session..");
    if (session_info == nullptr)
    {
      LOG_ERROR("Session info is null");
      return TeslaBLE_Status_E_ERROR_INVALID_SESSION;
    }

    int status = this->setEpoch(session_info->epoch);
    if (status != 0)
    {
      LOG_ERROR("Failed to set epoch");
      return status;
    }

    this->setCounter(session_info->counter);

    uint32_t generated_at = std::time(nullptr);
    uint32_t time_zero = generated_at - session_info->clock_time;
    this->setTimeZero(time_zero);

    // load the public key
    LOG_DEBUG("Loading Tesla key");
    int return_code = this->loadTeslaKey(session_info->publicKey.bytes, session_info->publicKey.size);
    if (return_code != 0)
    {
      LOG_ERROR("Failed to load Tesla key");
      return return_code;
    }

    this->setIsValid(true);
    return 0;
  }

  void Peer::setIsValid(bool is_valid)
  {
    this->is_valid_ = is_valid;
  }

  int Peer::ConstructADBuffer (Signatures_SignatureType signature_type,
                               const char               *VIN,
                               uint32_t                 expires_at,
                               pb_byte_t                *output_buffer,
                               size_t                   *output_length,
                               uint32_t                 flags,
                               const pb_byte_t          *request_hash,
                               size_t                   request_hash_length,
                               uint32_t                 fault,
                               uint32_t                 response_counter) const
  {
    size_t index = 0;
    const bool is_response = (signature_type == Signatures_SignatureType_SIGNATURE_TYPE_AES_GCM_RESPONSE);
    // Signature type
    output_buffer[index++] = Signatures_Tag_TAG_SIGNATURE_TYPE;
    output_buffer[index++] = 0x01;
    output_buffer[index++] = signature_type;
    // Domain
    output_buffer[index++] = Signatures_Tag_TAG_DOMAIN;
    output_buffer[index++] = 0x01;
    output_buffer[index++] = this->domain;
    // Personalization (VIN)
    size_t vin_length = strlen(VIN);
    output_buffer[index++] = Signatures_Tag_TAG_PERSONALIZATION;
    output_buffer[index++] = vin_length;
    memcpy(output_buffer + index, VIN, vin_length);
    index += vin_length;
    // Epoch
    if (!is_response)
    {
      output_buffer[index++] = Signatures_Tag_TAG_EPOCH;
      output_buffer[index++] = 0x10; // Assuming epoch is always 16 bytes
      memcpy(output_buffer + index, &this->epoch_, 16);
      index += 16;
      // Expires at
      output_buffer[index++] = Signatures_Tag_TAG_EXPIRES_AT;
      output_buffer[index++] = 0x04;
      output_buffer[index++] = (expires_at >> 24) & 0xFF;
      output_buffer[index++] = (expires_at >> 16) & 0xFF;
      output_buffer[index++] = (expires_at >> 8) & 0xFF;
      output_buffer[index++] = expires_at & 0xFF;
    }
    // Counter
    const uint32_t counter = is_response ? response_counter : this->counter_;
    output_buffer[index++] = Signatures_Tag_TAG_COUNTER;
    output_buffer[index++] = 0x04;
    output_buffer[index++] = (counter >> 24) & 0xFF;
    output_buffer[index++] = (counter >> 16) & 0xFF;
    output_buffer[index++] = (counter >> 8) & 0xFF;
    output_buffer[index++] = counter & 0xFF;
    if (flags > 0 || signature_type == Signatures_SignatureType_SIGNATURE_TYPE_AES_GCM_RESPONSE) {
      // Flags (always included for responses, don't include for request)
      // For backwards compatibility, message flags are only explicitly added to
      // the metadata hash if at least one of them is set. (If a MITM
      // clears these bits, the hashes will not match, as desired).
      output_buffer[index++] = Signatures_Tag_TAG_FLAGS;
      output_buffer[index++] = 0x04;
      output_buffer[index++] = (flags >> 24) & 0xFF;
      output_buffer[index++] = (flags >> 16) & 0xFF;
      output_buffer[index++] = (flags >> 8) & 0xFF;
      output_buffer[index++] = flags & 0xFF;
    }

    if (signature_type == Signatures_SignatureType_SIGNATURE_TYPE_AES_GCM_RESPONSE)
    {
      // Request hash
      if (request_hash != nullptr && request_hash_length > 0) {
        output_buffer[index++] = Signatures_Tag_TAG_REQUEST_HASH;
        output_buffer[index++] = request_hash_length;
        memcpy(output_buffer + index, request_hash, request_hash_length);
        index += request_hash_length;
      }

      // Fault (for responses)
      output_buffer[index++] = Signatures_Tag_TAG_FAULT;
      output_buffer[index++] = 0x04;
      output_buffer[index++] = (fault >> 24) & 0xFF;
      output_buffer[index++] = (fault >> 16) & 0xFF;
      output_buffer[index++] = (fault >> 8) & 0xFF;
      output_buffer[index++] = fault & 0xFF;
    }

    // Terminal byte
    output_buffer[index++] = Signatures_Tag_TAG_END;

    *output_length = index;
    return 0;
  }

  int Peer::ConstructRequestHash(
      Signatures_SignatureType auth_type,
      const pb_byte_t* auth_tag,
      size_t auth_tag_length,
      pb_byte_t* request_hash,
      size_t* request_hash_length) const
  {
    if (auth_tag == nullptr || request_hash == nullptr || request_hash_length == nullptr) {
      LOG_ERROR("Invalid parameters for ConstructRequestHash");
      return TeslaBLE_Status_E_ERROR_ENCRYPT;
    }

    // First byte is the authentication type
    request_hash[0] = auth_type;

    // For Vehicle Security domain, truncate HMAC-SHA256 to 16 bytes
    size_t tag_length = (auth_type == Signatures_SignatureType_SIGNATURE_TYPE_HMAC_PERSONALIZED &&
                        this->domain == UniversalMessage_Domain_DOMAIN_VEHICLE_SECURITY)
                       ? 16
                       : auth_tag_length;

    memcpy(request_hash + 1, auth_tag, tag_length);
    *request_hash_length = tag_length + 1;  // +1 for the auth type byte

    return 0;
  }
  int Peer::DecryptResponse (const pb_byte_t* input_buffer,
                             size_t           input_length,
                             const pb_byte_t* nonce,
                             pb_byte_t*       tag,
                             const pb_byte_t* request_hash,
                             size_t           request_hash_length,
                             uint32_t         flags,
                             uint32_t         fault,
                             pb_byte_t*       output_buffer,
                             size_t           output_buffer_length,
                             size_t*          output_length,
                             uint32_t         response_counter) const
  {
   if (!isPrivateKeyInitialized())
    {
      LOG_ERROR ("[DecryptResponse] Private key not initialized");
      return TeslaBLE_Status_E_ERROR_PRIVATE_KEY_NOT_INITIALIZED;
    }    
    // Construct AD buffer for response
    pb_byte_t ad_buffer[256];
    size_t ad_length;
    int return_code = ConstructADBuffer (Signatures_SignatureType_SIGNATURE_TYPE_AES_GCM_RESPONSE, this->vin_.c_str(), 0, ad_buffer, &ad_length, flags, request_hash, request_hash_length, fault);
    if (return_code != 0)
    {
      LOG_ERROR("[DecryptResponse] Failed to construct AD buffer");
      return return_code;
    }
    // Hash the AD buffer
    uint8_t ad_hash[32];
    size_t hash_length = 0;
    psa_status_t status = psa_hash_compute (PSA_ALG_SHA_256, ad_buffer, ad_length, ad_hash, sizeof(ad_hash), &hash_length);
    if ((status != PSA_SUCCESS) || (hash_length != sizeof(ad_hash)))
    {
      LOG_ERROR ("[DecryptResponse] SHA256 failed: %d", (int) status);
      return TeslaBLE_Status_E_ERROR_DECRYPT;
    }
    // Import the shared AES key.
    psa_key_id_t aes_key = PSA_KEY_ID_NULL;
    status = import_shared_aes_key (this->shared_secret_sha1_, &aes_key);
    if (status != PSA_SUCCESS)
    {
      LOG_ERROR ("[DecryptResponse] AES key import failed: %d", (int) status);
      return TeslaBLE_Status_E_ERROR_DECRYPT;
    }
    // PSA expects ciphertext followed by the authentication tag.
    std::vector<uint8_t> ciphertext(input_length + 16);
    memcpy (ciphertext.data(), input_buffer, input_length);
    memcpy (ciphertext.data() + input_length, tag, 16);
    size_t decrypted_length = 0;
    status = psa_aead_decrypt (aes_key, PSA_ALG_GCM, nonce, 12, ad_hash, sizeof(ad_hash), ciphertext.data(), ciphertext.size(), output_buffer, output_buffer_length, &decrypted_length);
    psa_destroy_key(aes_key);
    if (status != PSA_SUCCESS)
    {
      LOG_ERROR ("[DecryptResponse] AES-GCM decryption failed: %d", (int) status);
      return TeslaBLE_Status_E_ERROR_DECRYPT;
    }
    *output_length = decrypted_length;
    return 0;
    }

    // Start decryption
    return_code = mbedtls_gcm_starts(&aes_context, MBEDTLS_GCM_DECRYPT,
                                    nonce, 12);  // nonce is always 12 bytes
    if (return_code != 0) {
      LOG_ERROR("[DecryptResponse] GCM start error: -0x%04x", (unsigned int)-return_code);
      return TeslaBLE_Status_E_ERROR_DECRYPT;
    }

    // Set AD hash as AAD
    mbedtls_gcm_update_ad(&aes_context, ad_hash, sizeof(ad_hash));

    // Decrypt the message
    return_code = mbedtls_gcm_update(&aes_context, input_buffer, input_length,
                                    output_buffer, output_buffer_length, output_length);
    if (return_code != 0) {
      LOG_ERROR("[DecryptResponse] Decryption error in gcm_update: -0x%04x", (unsigned int)-return_code);
      return TeslaBLE_Status_E_ERROR_DECRYPT;
    }

    // Finalize and verify the tag
    size_t finish_length = 0;
    pb_byte_t finish_buffer[16];
//    return_code = mbedtls_gcm_finish(&aes_context, finish_buffer, sizeof(finish_buffer),
//                                    &finish_length, tag, 16);  // tag is always 16 bytes
uint8_t computed_tag[16];
return_code = mbedtls_gcm_finish(&aes_context, finish_buffer, sizeof(finish_buffer),
                                 &finish_length, computed_tag, sizeof(computed_tag));
// diagnostic only; use a constant-time compare in real code
if (return_code == 0 && memcmp(computed_tag, tag, 16) != 0)
  LOG_ERROR("[DecryptResponse] TAG MISMATCH");
    if (return_code != 0) {
      LOG_ERROR("[DecryptResponse] Authentication failed in gcm_finish: -0x%04x", (unsigned int)-return_code);
      return TeslaBLE_Status_E_ERROR_DECRYPT;
    }

    mbedtls_gcm_free(&aes_context);
    return 0;
  }

  bool Peer::ValidateResponseCounter(uint32_t counter, uint32_t request_id) {
    std::lock_guard<std::mutex> guard(this->counter_mutex_);
    
    // Check if we've seen this counter for this request before
    auto it = response_counters_.find(request_id);
    if (it != response_counters_.end()) {
      const auto& used_counters = it->second;
      if (used_counters.find(counter) != used_counters.end()) {
        LOG_ERROR("Counter %" PRIu32 " has been previously used for request %" PRIu32, counter, request_id);
        return false;
      }
    }
    
    // Store the counter
    response_counters_[request_id].insert(counter);
    return true;
  }

  int Peer::Encrypt (const pb_byte_t *input_buffer,
                     size_t           input_buffer_length,
                     pb_byte_t       *output_buffer,
                     size_t           output_buffer_length,
                     size_t          *output_length,
                     pb_byte_t       *signature_buffer,
                     pb_byte_t       *ad_buffer,
                     size_t           ad_buffer_length,
                     pb_byte_t        nonce[12]) const
  {
    if (!isPrivateKeyInitialized())
    {
      LOG_ERROR ("[Encrypt] Private key is not initialized");
      return TeslaBLE_Status_E_ERROR_PRIVATE_KEY_NOT_INITIALIZED;
    }
    if ((output_buffer_length < input_buffer_length) || (output_length == nullptr))
    {
      LOG_ERROR ("[Encrypt] Invalid output buffer");
      return TeslaBLE_Status_E_ERROR_ENCRYPT;
    }
    // Hash the AD buffer.
    uint8_t ad_hash[32];
    size_t hash_length = 0;
    psa_status_t status = psa_hash_compute (PSA_ALG_SHA_256, ad_buffer, ad_buffer_length, ad_hash, sizeof(ad_hash), &hash_length);
    if ((status != PSA_SUCCESS) || (hash_length != sizeof(ad_hash)))
    {
      LOG_ERROR ("[Encrypt] SHA256 failed: %d", (int) status);
      return TeslaBLE_Status_E_ERROR_ENCRYPT;
    }
    // Import the shared AES key.
    psa_key_id_t aes_key = PSA_KEY_ID_NULL;
    status = import_shared_aes_key (this->shared_secret_sha1_, &aes_key);
    if (status != PSA_SUCCESS)
    {
      LOG_ERROR ("[Encrypt] AES key import failed: %d", (int) status);
      return TeslaBLE_Status_E_ERROR_ENCRYPT;
    }
    // Generate a new nonce.
    generateNonce(nonce);
    // PSA returns ciphertext followed by the 16-byte GCM tag.
    std::vector<uint8_t> ciphertext(input_buffer_length + 16);
    size_t ciphertext_length = 0;
    status = psa_aead_encrypt (aes_key, PSA_ALG_GCM, nonce, 12, ad_hash, sizeof(ad_hash), input_buffer, input_buffer_length, ciphertext.data(), ciphertext.size(), &ciphertext_length);
    psa_destroy_key (aes_key);
    if ((status != PSA_SUCCESS) || (ciphertext_length != (input_buffer_length + 16)))
    {
      LOG_ERROR ("[Encrypt] AES-GCM encryption failed: %d", (int) status);
      return TeslaBLE_Status_E_ERROR_ENCRYPT;
    }
    // Separate ciphertext and authentication tag.
    *output_length = input_buffer_length;
    memcpy(output_buffer, ciphertext.data(), *output_length);
    memcpy(signature_buffer, ciphertext.data() + *output_length, 16);
    return 0;
  }
} // namespace TeslaBLE
