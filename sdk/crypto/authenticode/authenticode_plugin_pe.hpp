/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   authenticode_plugin_pe.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 * 2005.07.07   Soo Han, Kim        implemented using windows sdk
 * 2012.03.08   Soo Han, Kim        refactor (codename.merlin)
 * 2017.07.06   Soo Han, Kim        implemented using openssl (codename.grape)
 * 2023.02.06   Soo Han, Kim        refactor plugin_pe, plugin_msi, plugin_cabinet (codename.unicorn)
 * 2023.08.27   Soo Han, Kim        refactor (codename.hotplace)
 */

#ifndef __HOTPLACE_SDK_CRYPTO_AUTHENTICODE_AUTHENTICODEPLUGINPE__
#define __HOTPLACE_SDK_CRYPTO_AUTHENTICODE_AUTHENTICODEPLUGINPE__

#include <hotplace/sdk/crypto/authenticode/authenticode_plugin.hpp>

namespace hotplace {
namespace crypto {

/**
 * @brief Windows PE authenticode
 */
class HOTPLACE_CRYPTO_API authenticode_plugin_pe : public authenticode_plugin {
   public:
    authenticode_plugin_pe();
    virtual ~authenticode_plugin_pe();

    /**
     * @brief is kind of
     * @param[in] filestream - (file_stream*)
     */
    virtual bool is_kind_of(file_stream* filestream);
    /**
     * @brief extract IMAGE_DIRECTORY_ENTRY_SECURITY(4) data
     * @param[in] filestream - (file_stream*)
     * @param[out] data - (binary_t&)
     * @return error code (see error.hpp)
     */
    virtual return_t read_authenticode(file_stream* filestream, binary_t& data);
    /**
     * @brief where is the authenticode located at ?
     * @param[in] filestream - (file_stream*)
     * @param[out] begin - (size_t&)
     * @param[out] size - (size_t&)
     * @return error code (see error.hpp)
     */
    return_t read_authenticode(file_stream* filestream, size_t& begin, size_t& size);
    /**
     * @brief write directory entry data
     * @param[in] filestream - (file_stream*)
     * @param[in] data - (binary_t)
     * @return error code (see error.hpp)
     */
    virtual return_t write_authenticode(file_stream* filestream, binary_t data);

    /**
     * @brief calcurate hash
     * @param[in] filestream - (file_stream*)
     * @parm const char* algorithm [in] "sha1", ...
     * @param[out] output - (binary_t&)
     */
    virtual return_t digest(file_stream* filestream, const char* algorithm, binary_t& output);

    /* separated authenticode */

    /**
     * @brief is a signed separated file
     */
    virtual bool separated() const;
    /**
     * @brief find a separated file list
     * @param[in] pathlist - (std::list<std::string>)
     * @param[in] filepathname_not_signed - (std::string)
     * @param[out] filelist - (std::list<std::string>&) signed files
     */
    virtual return_t find_if_separated(std::string filepathname_not_signed, std::list<std::string> pathlist, std::list<std::string>& filelist);
    /**
     * @brief verify a separated file
     * @param[in] file_not_signed - (std::string) not signed file
     * @param[in] file_signed - (std::string) signed file
     * @param[out] result - (uint32*)
     */
    virtual return_t verify_if_separated(std::string file_not_signed, std::string file_signed, uint32* result);
    /**
     * @brief extract PE checksum
     * @param[in] filestream - (file_stream*)
     * @param[out] out_checksum_value - (uint32*)
     * @return error code (see error.hpp)
     */
    return_t read_checksum(file_stream* filestream, uint32* out_checksum_value);
    /**
     * @brief update and extract PE checksum
     * @param[in] filestream - (file_stream*)
     * @param[out] out_checksum_value - (uint32*)
     * @return error code (see error.hpp)
     */
    return_t update_checksum(file_stream* filestream, uint32* out_checksum_value);
    return_t calc_checksum(file_stream* filestream, uint32* out_checksum_value);

    /**
     * @return authenticode_engine_id_t
     */
    virtual authenticode_engine_id_t id() const;
};

}  // namespace crypto
}  // namespace hotplace

#endif
