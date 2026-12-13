/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   odbc_field.hpp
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

#ifndef __HOTPLACE_SDK_ODBC_BASIC_ODBCFIELD__
#define __HOTPLACE_SDK_ODBC_BASIC_ODBCFIELD__

#include <hotplace/sdk/base/system/datetime.hpp>
#include <hotplace/sdk/base/system/shared_instance.hpp>
#include <hotplace/sdk/odbc/types.hpp>

namespace hotplace {
namespace odbc {

class HOTPLACE_ODBC_API odbc_field {
   public:
    /**
     * @brief Construct a field descriptor from column metadata and its data buffer.
     * @param[in] index - (int)
     * @param[in] data_type - (int)
     * @param[in] column_type - (int)
     * @param[in] column_size - (int)
     * @param[in] column_data - (LPBYTE)
     * @param[in] field_info_ptr - (odbc_field*)

     * @sa
     * @remarks
     */
    odbc_field(int index, int data_type, int column_type, int column_size, unsigned char* column_data, odbc_field* field_info_ptr = nullptr);
    /**
     * @brief

     * @sa
     * @remarks
     */
    ~odbc_field();

    /**
     * @brief Convert the field value to an integer.
     * @return Converted integer value; returns zero for unsupported binary and timestamp field types.
     * @sa
     * @remarks
     */
    int as_integer(void);
    /**
     * @brief Convert the field value to a double.
     * @return Converted numeric value; returns zero for unsupported binary and timestamp field types.
     */
    double as_double(void);

    /**
     * @brief Convert the field value to a string.
     * @return Pointer to the converted string data stored in str.
     * @sa
     * @remarks
     */
    const char* as_string(ansi_string& str, UINT nCodePage = 0);
#if defined _UNICODE || defined UNICODE
    const wchar_t* as_string(wide_string& str, UINT nCodePage = CP_ACP);
#endif

    /**
     * @brief Get the SQL column type.
     * @return The SQL column type recorded for this field.
     * @sa
     * @remarks
     */
    int get_type(void) { return _column_type; }
    /**
     * @brief Get the field name.
     * @return Pointer to the field name stored in str.
     * @sa
     * @remarks
     */
    const char* get_field_name(ansi_string& str);
#if defined _UNICODE || defined UNICODE
    const wchar_t* get_field_name(wide_string& str);
#endif

    int addref();
    int release();

   protected:
   private:
    int _index;
    int _data_type;
    int _column_type;
    int _column_size;
    datetime _datetime;  ///< SQL_TIMESTAMP
    odbc_field* _field_info;

    typedef union _field_data_t  // according to _data_type
    {
        int i;     // SQL_BIT, SQL_TINYINT, SQL_INTEGER, SQL_SMALLINT
        float f;   // SQL_FLOAT
        double d;  // SQL_DOUBLE
        void* p;   // ...
    } field_data_t;

    field_data_t _field_data;

    t_shared_reference<odbc_field> _shared;
};

}  // namespace odbc
}  // namespace hotplace

#endif
