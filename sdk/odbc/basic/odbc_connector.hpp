/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   odbc_connector.hpp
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

#ifndef __HOTPLACE_SDK_ODBC_BASIC_ODBCCONNECTOR__
#define __HOTPLACE_SDK_ODBC_BASIC_ODBCCONNECTOR__

#include <hotplace/sdk/base/system/shared_instance.hpp>
#include <hotplace/sdk/odbc/types.hpp>

namespace hotplace {
namespace odbc {

class HOTPLACE_ODBC_API odbc_connector {
   public:
    /**
     * @brief       constructor

     * @remarks
     * @sa
     * @remarks
     */
    odbc_connector();
    /**
     * @brief       destructor

     * @remarks
     * @sa
     */
    ~odbc_connector();
    /**
     * @brief       Connect to database
     * @param[out] dbquery - (odbc_query**)
     * @param[in] connection_string - (LPCTSTR)
     * @param[in] tmo_seconds - (uint32 optional)
     * @return ODBC connection status; returns a non-success code when connection setup fails.
     */
    return_t connect(odbc_query** dbquery, const char* connection_string, uint32 tmo_seconds = -1);
#if defined _UNICODE || defined UNICODE
    return_t connect(odbc_query** dbquery, const wchar_t* connection_string, uint32 tmo_seconds = -1);
#endif
    /**
     * @brief       disconnect
     * @param[in] dbc_handle - (HDBC) HDBC handle
     * @return errorcode_t::success in the current implementation; SQLDisconnect and SQLFreeHandle results are not propagated.
     * @remarks
     * @sa
     */
    static return_t disconnect(HDBC dbc_handle);
    /**
     * @brief       connection status
     * @param[in] dbc_handle - (HDBC) HDBC handle
     * @return True when the ODBC connection is reported alive; false when it is disconnected or the status query fails.
     * @remarks
     * @sa
     */
    static bool is_connected(HDBC dbc_handle);
    /**
     * @brief       close recordset
     * @param[in] dbquery - (odbc_query*) Query object to release.
     * @return Error code (see error.hpp); invalid_parameter is returned when dbquery is null, otherwise the query reference is released.
     * @remarks
     * @sa
     */
    return_t close(odbc_query* dbquery);

    /**
     * @brief       connection pool
     * @return True when ODBC connection pooling is enabled; false when disabled or when the environment query fails.
     * @sa
     * @remarks
     */
    bool is_connection_pooled(void);

    int addref();
    int release();

   protected:
    return_t odbc_startup();
    return_t odbc_cleanup();

   private:
    HENV _env_handle;
    t_shared_reference<odbc_connector> _shared;
};

}  // namespace odbc
}  // namespace hotplace

#endif
