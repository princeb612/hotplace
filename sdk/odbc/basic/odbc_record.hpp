/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   odbc_record.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 * 2002.10.24   Soo Han, Kim        codename.hush2002
 * 2007.07.01   Soo Han, Kim        asynchronous query
 * 2009.11.06   Soo Han, Kim        unicode
 * 2023.09.07   Soo Han, Kim        refactor
 */

#ifndef __HOTPLACE_SDK_ODBC_BASIC_ODBCRECORD__
#define __HOTPLACE_SDK_ODBC_BASIC_ODBCRECORD__

#include <hotplace/sdk/base/system/shared_instance.hpp>
#include <hotplace/sdk/odbc/types.hpp>

namespace hotplace {
namespace odbc {

/**
 * @brief   record (tuple)
 */
class HOTPLACE_ODBC_API odbc_record {
   public:
    /**
     * @brief   constructor
     */
    odbc_record();
    /**
     * @brief   destructor
     */
    ~odbc_record();

    /**
     * @brief   operator <<
     * @param[in] pField - (odbc_field*) 추가할 필드
     * @return Reference to this record after appending the field pointer.
     * @sa
     * @remarks
     */
    odbc_record& operator<<(odbc_field* pField);
    /**
     * @brief   추가된 모든 필드를 삭제한다.
     * @return errorcode_t::success after releasing and removing all stored field references.
     * @sa
     * @remarks
     */
    return_t clear();

    /**
     * @brief   인덱스로 필드를 구한다.
     * @param[in] nIndex - (int) 인덱스
     * @return Pointer to the field at the requested zero-based index; std::vector::at throws when the index is out of range.
     * @sa
     * @remarks
     */
    odbc_field* get_field(int nIndex);
    /**
     * @brief   필드 이름으로 필드를 구한다
     * @param[in] tszName - (LPTSTR) 필드 이름
     * @return Pointer to the matching field, or nullptr when no field with that name is found.
     * @sa
     * @remarks
     */
    odbc_field* get_field(LPSTR tszName);
#if defined _UNICODE || defined UNICODE
    odbc_field* get_field(LPWSTR tszName);
#endif

    /**
     * @brief   레코드에 추가된 필드의 갯수
     * @return Number of fields currently stored in the record.
     * @sa
     * @remarks
     */
    int count(void);

    int addref();
    int release();

   protected:
    typedef std::vector<odbc_field*> odbc_field_vector_t;
    odbc_field_vector_t _odbc_columns;  ///< row
    t_shared_reference<odbc_record> _shared;
};

}  // namespace odbc
}  // namespace hotplace

#endif
