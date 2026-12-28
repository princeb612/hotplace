/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   oauth2_credentials.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   OAuth 2.0 application registration, authorization-code, access-token, and
 *         refresh-token storage used by the OAuth 2.0 grant providers.
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_NET_HTTP_AUTH_OAUTH2CREDENTIALS__
#define __HOTPLACE_SDK_NET_HTTP_AUTH_OAUTH2CREDENTIALS__

#include <ctime>
#include <functional>
#include <hotplace/sdk/base/system/critical_section.hpp>
#include <hotplace/sdk/base/system/shared_instance.hpp>
#include <hotplace/sdk/net/types.hpp>
#include <map>
#include <set>

namespace hotplace {
namespace net {

/**
 * @brief Internal token map helper; callers must hold the owning credentials lock.
 */
template <typename TYPE_T, typename OBJECT_T>
class t_tokens {
   public:
    typedef typename std::map<TYPE_T, OBJECT_T> tokens_map_t;
    typedef typename std::function<void(OBJECT_T)> token_handler_t;

    t_tokens() {}

    return_t insert(TYPE_T key, OBJECT_T object, token_handler_t handler = nullptr) {
        return_t ret = errorcode_t::success;
        if (handler) {
            handler(object);
        }
        _tokens.insert(std::make_pair(key, object));
        return ret;
    }

    return_t find(TYPE_T key, OBJECT_T* object = nullptr, token_handler_t handler = nullptr) {
        return_t ret = errorcode_t::success;
        __try2 {
            auto iter = _tokens.find(key);
            if (_tokens.end() == iter) {
                ret = errorcode_t::not_found;
                __leave2;
            } else {
                OBJECT_T item = iter->second;
                if (handler) {
                    handler(item);
                }
                if (object) {
                    *object = item;
                }
            }
        }
        __finally2 {}
        return ret;
    }

    return_t remove(TYPE_T key, token_handler_t handler = nullptr) {
        return_t ret = errorcode_t::success;
        __try2 {
            auto iter = _tokens.find(key);
            if (_tokens.end() == iter) {
                ret = errorcode_t::not_found;
                __leave2;
            } else {
                OBJECT_T item = iter->second;
                if (handler) {
                    handler(item);
                }
                _tokens.erase(iter);
            }
        }
        __finally2 {}
        return ret;
    }

    return_t clear(token_handler_t handler = nullptr) {
        return_t ret = errorcode_t::success;
        if (handler) {
            for (const auto& item : _tokens) {
                handler(item.second);
            }
        }
        _tokens.clear();
        return ret;
    }

   private:
    tokens_map_t _tokens;
};

/**
 * @brief Internal expiry-ordered collection; callers must provide synchronization.
 */
template <typename OBJECT_T>
class t_expirable {
   public:
    typedef typename std::multimap<time_t, OBJECT_T> expires_t;
    typedef typename std::function<void(OBJECT_T)> token_handler_t;

    t_expirable() {}
    virtual ~t_expirable() { clear(); }

    virtual return_t insert(time_t time, OBJECT_T object, token_handler_t handler = nullptr) {
        return_t ret = errorcode_t::success;
        if (handler) {
            handler(object);
        }
        _expires.insert(std::make_pair(time, object));
        return ret;
    }

    template <typename PREDICATE_T>
    return_t remove_if(PREDICATE_T predicate, token_handler_t handler = nullptr) {
        for (auto iter = _expires.begin(); iter != _expires.end();) {
            if (predicate(iter->second)) {
                if (handler) {
                    handler(iter->second);
                }
                iter = _expires.erase(iter);
            } else {
                ++iter;
            }
        }
        return errorcode_t::success;
    }

    virtual return_t expire(token_handler_t handler = nullptr) {
        return_t ret = errorcode_t::success;
        datetime dt;
        struct timespec ts;
        dt.gettimespec(&ts);
        time_t now = ts.tv_sec;

        for (auto iter = _expires.begin(); iter != _expires.end();) {
            if (now >= iter->first) {
                // expired
                if (handler) {
                    handler(iter->second);
                }
                _expires.erase(iter++);
            } else {
                // future
                break;
            }
        }
        return ret;
    }

    virtual return_t clear(token_handler_t handler = nullptr) {
        return_t ret = errorcode_t::success;
        if (handler) {
            for (const auto& item : _expires) {
                handler(item.second);
            }
        }
        _expires.clear();
        return ret;
    }

   protected:
   private:
    expires_t _expires;
};

/**
 * @brief Internal set of unique values with expiry tracking; callers must synchronize access.
 */
template <typename OBJECT_T>
class t_expirable_tokens : t_expirable<OBJECT_T> {
   public:
    typedef typename std::set<OBJECT_T> tokens_set_t;
    typedef typename std::function<void(OBJECT_T)> token_handler_t;

    t_expirable_tokens() : t_expirable<OBJECT_T>() {}

    virtual return_t insert(time_t time, OBJECT_T object, token_handler_t handler = nullptr) {
        return_t ret = errorcode_t::success;
        auto pib = _tokens.insert(object);
        if (pib.second) {
            t_expirable<OBJECT_T>::insert(time, object, handler);
        } else {
            ret = errorcode_t::already_exist;
        }
        return ret;
    }

    virtual return_t find(OBJECT_T object) {
        return_t ret = errorcode_t::success;
        expire();
        auto iter = _tokens.find(object);
        if (_tokens.end() == iter) {
            ret = errorcode_t::not_found;
        }
        return ret;
    }

    virtual return_t expire(token_handler_t handler = nullptr) {
        return_t ret = errorcode_t::success;
        t_expirable<OBJECT_T>::expire([&](OBJECT_T object) -> void {
            auto iter = _tokens.find(object);
            if (_tokens.end() != iter) {
                if (handler) {
                    handler(*iter);
                }
                _tokens.erase(iter);
            }
        });
        return ret;
    }

    virtual return_t clear(token_handler_t handler = nullptr) {
        return_t ret = errorcode_t::success;
        t_expirable<OBJECT_T>::clear(handler);
        _tokens.clear();
        return ret;
    }

   private:
    tokens_set_t _tokens;
};

/**
 * @brief Reference-counted OAuth 2.0 access/refresh token pair.
 * @details Stores the owning client identifier and expiration interval alongside the
 *          access and refresh token values.
 */
class HOTPLACE_NET_API access_token_t {
   public:
    access_token_t(const std::string& client_id, const std::string& accesstoken, const std::string& refreshtoken, const std::string& scope, uint16 expire);

    std::string access_token() const;
    std::string refresh_token() const;
    std::string client_id() const;
    std::string scope() const;
    bool has_scope(const std::string& scope) const;
    bool expired();
    time_t expire_time();

    void addref();
    void release();

   private:
    std::string _client_id;
    std::string _access_token;
    std::string _refresh_token;
    std::string _scope;
    datetime _time;
    uint16 _expire;

    t_shared_reference<access_token_t> _shared;
};

/**
 * @brief OAuth 2.0 client and token credential store.
 * @details Registers web applications and redirect URIs, issues and verifies short-lived
 *          authorization codes, and grants, validates, refreshes, or revokes tokens.
 * @example
 *          std::string client_id, client_secret;
 *          credentials.add(client_id, client_secret, "user-1", "sample-app",
 *                          "https://client.example/callback", {"read"});
 */
class HOTPLACE_NET_API oauth2_credentials {
   public:
    oauth2_credentials();
    ~oauth2_credentials();

    /**
     * @brief   Register a web application and generate its client identifier and secret.
     * @param[out] client_id - (std::string&)
     * @param[out] client_secret - (std::string&)
     * @param[in] userid - (const std::string&)
     * @param[in] appname - (const std::string&)
     * @param[in] redirect_uri - (const std::string&)
     * @param[in] scope - (std::list<std::string>)
     */
    return_t add(std::string& client_id, std::string& client_secret, const std::string& userid, const std::string& appname, const std::string& redirect_uri,
                 std::list<std::string> scope);
    /**
     * @brief   Insert a previously registered web application's credentials.
     * @param[in] client_id - (const std::string&)
     * @param[in] client_secret - (const std::string&)
     * @param[in] userid - (const std::string&)
     * @param[in] appname - (const std::string&)
     * @param[in] redirect_uri - (const std::string&)
     * @param[in] scope - (std::list<std::string>)
     */
    return_t insert(const std::string& client_id, const std::string& client_secret, const std::string& userid, const std::string& appname,
                    const std::string& redirect_uri, std::list<std::string> scope);
    /**
     * @brief   Remove a registered web application by client identifier.
     * @param[in] client_id - (const std::string&)
     */
    return_t remove(const std::string& client_id);
    /**
     * @brief   check
     */
    return_t check(const std::string& client_id, const std::string& redirect_uri);
    /** @brief Determine whether a registered client has a confidential-client secret. */
    return_t is_confidential_client(const std::string& client_id, bool& confidential);
    /** @brief Verify a presented secret against the registered OAuth client secret. */
    return_t authenticate_client(const std::string& client_id, const std::string& client_secret);
    /** @brief Validate a non-empty requested scope against the client's registered allow-list. */
    return_t validate_scope(const std::string& client_id, const std::string& scope);
    /** @brief Retrieve the granted scope set associated with a live access token. */
    return_t get_scope(const std::string& access_token, std::string& scope);
    /** @brief Test whether a live access token contains the requested scope token. */
    bool has_scope(const std::string& access_token, const std::string& scope);

    /**
     * @brief   list of client_id
     */
    return_t list(const std::string& userid, std::list<std::string>& clientid);

    /** @brief Issue a code for a custom flow without built-in client/redirect binding. */
    return_t grant_code(std::string& code, uint16 expire = 10 * 60);
    /** @brief Issue a code bound to the authorizing client and its registered redirect URI. */
    return_t grant_code(std::string& code, const std::string& client_id, const std::string& redirect_uri, uint16 expire = 10 * 60);
    /** @brief Issue a code bound to a client/redirect pair and an optional RFC 7636 PKCE challenge. */
    return_t grant_code(std::string& code, const std::string& client_id, const std::string& redirect_uri, const std::string& code_challenge,
                        const std::string& code_challenge_method, uint16 expire = 10 * 60);
    /** @brief Issue an authorization code bound to the approved scope set and optional PKCE challenge. */
    return_t grant_code(std::string& code, const std::string& client_id, const std::string& redirect_uri, const std::string& scope, const std::string& code_challenge,
                        const std::string& code_challenge_method, uint16 expire = 10 * 60);
    /** @brief Check whether a code exists and is still live; this does not redeem it. */
    return_t verify_grant_code(const std::string& code);
    /** @brief Atomically validate the code binding and consume a successful redemption. */
    return_t consume_grant_code(const std::string& code, const std::string& client_id, const std::string& redirect_uri);
    /** @brief Validate PKCE and atomically consume a bound authorization code. */
    return_t consume_grant_code(const std::string& code, const std::string& client_id, const std::string& redirect_uri, const std::string& code_verifier);
    /** @brief Validate and consume a code, returning the scope approved during authorization. */
    return_t consume_grant_code(const std::string& code, const std::string& client_id, const std::string& redirect_uri, const std::string& code_verifier,
                                std::string& scope);
    return_t expire_grant_codes();
    return_t clear_grant_codes();

    /**
     * @brief   Grant an access token and refresh token to a registered client.
     * @param[out] access_token - (std::string&)
     * @param[out] refresh_token - (std::string&)
     * @param[in] client_id - (const std::string&)
     * @param[in] expire - (uint16 optional)
     */
    return_t grant(std::string& access_token, std::string& refresh_token, const std::string& client_id, uint16 expire = 60 * 60);
    /** @brief Issue an access token and optionally a refresh token for the selected grant profile. */
    return_t grant(std::string& access_token, std::string& refresh_token, const std::string& client_id, uint16 expire, bool issue_refresh_token);
    /** @brief Issue a token pair carrying the already validated scope set. */
    return_t grant(std::string& access_token, std::string& refresh_token, const std::string& client_id, const std::string& scope, uint16 expire,
                   bool issue_refresh_token);
    /**
     * @brief   Revoke an access token and its associated token state.
     * @param[in] access_token - (const std::string&)
     */
    return_t revoke(const std::string& access_token);
    /** @brief Revoke an access or refresh token only when it belongs to the supplied client identifier. */
    return_t revoke_token(const std::string& token, const std::string& client_id, const std::string& token_type_hint = std::string());
    /**
     * @brief   validate
     * @param[in] access_token - (const std::string&)
     */
    return_t isvalid(const std::string& access_token);
    /**
     * @brief   refresh
     * @param[out] next_access_token - (std::string&)
     * @param[out] next_refresh_token - (std::string&)
     * @param[in] refresh_token - (const std::string&)
     * @param[in] expire - (uint16 optional)
     */
    return_t refresh(std::string& next_access_token, std::string& next_refresh_token, const std::string& refresh_token, uint16 expire = 60 * 60);
    /** @brief Rotate a refresh token only when it belongs to the supplied client identifier. */
    return_t refresh(std::string& next_access_token, std::string& next_refresh_token, const std::string& refresh_token, const std::string& client_id,
                     uint16 expire = 60 * 60);
    /** @brief Rotate a refresh token while preserving or narrowing its previously granted scope. */
    return_t refresh(std::string& next_access_token, std::string& next_refresh_token, const std::string& refresh_token, const std::string& client_id,
                     const std::string& requested_scope, uint16 expire);

    void revoke_if_expired();

   protected:
    void clear();

   private:
    critical_section _lock;

    /**
     *  web application > client id
     *  login: userid
     *
     *  + add app
     *  = list app
     *    [1] app1 - delete
     *    [2] app2 - delete
     */

    typedef struct _webapp_t {
        std::string userid;

        std::string appname;
        std::string redirect_uri;
        std::list<std::string> scope;

        std::string client_id;
        std::string client_secret;

        std::string email;
        std::string email_developer;

        _webapp_t() {}
        _webapp_t& clear() {
            userid.clear();
            appname.clear();
            redirect_uri.clear();
            scope.clear();
            client_id.clear();
            client_secret.clear();
            email.clear();
            email_developer.clear();
            return *this;
        }
    } webapp_t;

    typedef std::multimap<std::string, std::string> user_clientid_t;  // multimap<userid, client_id>
    typedef std::map<std::string, webapp_t> webapps_t;                // map<client_id, webapp_t>
    user_clientid_t _user_clientid;
    webapps_t _webapps;

    struct grant_code_t {
        std::string client_id;
        std::string redirect_uri;
        std::string code_challenge;
        std::string code_challenge_method;
        std::string scope;
        time_t expires_at = 0;
    };
    std::map<std::string, grant_code_t> _grant_codes;

    t_tokens<std::string, access_token_t*> _access_tokens;
    t_tokens<std::string, access_token_t*> _refresh_tokens;
    // Retain invalidated refresh-token values so public-client reuse can revoke the active token family.
    std::map<std::string, std::string> _refresh_token_families;        // refresh token -> family identifier
    std::map<std::string, std::string> _refresh_family_access_tokens;  // family identifier -> active access token
    t_expirable<access_token_t*> _expirable;
};

}  // namespace net
}  // namespace hotplace

#endif
