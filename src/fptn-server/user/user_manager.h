/*=============================================================================
Copyright (c) 2024-2026 Stas Skokov

Distributed under the MIT License (https://opensource.org/licenses/MIT)
=============================================================================*/

#pragma once

#include <memory>
#include <string>

#include <boost/asio/awaitable.hpp>

#include "common/user/common_user_manager.h"

#include "fptn-protocol-lib/https/api_client/api_client.h"

namespace fptn::user {

enum class LoginStatus : int {
  kSuccess,
  kInvalidCredentials,
  kAuthServerUnavailable
};

/**
 * @class Manager
 * @brief Handles user authentication and bandwidth retrieval for both local and
 * remote servers.
 */
class UserManager {
 public:
  /**
   * @brief Constructs a Manager object.
   *
   * @param userfile Path to the local user file for authentication.
   * @param use_remote_server Flag indicating whether to use remote server
   * authentication.
   * @param remote_server_ip IP address of the remote authentication server.
   * @param remote_server_port Port number of the remote authentication server.
   */
  explicit UserManager(const std::string& userfile,
      bool use_remote_server,
      std::string remote_server_ip,
      int remote_server_port,
      std::string servers_file,
      std::string premium_servers_file,
      std::string censored_zone_servers_file);

  /**
   * @brief Authenticates the user and retrieves the bandwidth limit.
   *
   * If the remote server is enabled, the credentials will be checked against
   * the remote server. Otherwise, local authentication will be used.
   *
   * @param username The username of the user.
   * @param password The password of the user.
   * @param bandwidth_bit The bandwidth limit in bits for the user. Set upon
   * successful login.
   *
   * @return `true` if the login is successful, `false` otherwise.
   */
  bool Login(const std::string& username,
      const std::string& password,
      int& bandwidth_bit) const;

  boost::asio::awaitable<LoginStatus> LoginAsync(const std::string& username,
      const std::string& password,
      int& bandwidth_bit) const;

  /**
   * @brief Authenticates the user and returns the server list as JSON.
   *
   * If the remote server is enabled, the request is forwarded to it.
   */
  boost::asio::awaitable<fptn::protocol::https::Response> ServersAsync(
      const std::string& username, const std::string& password) const;

 private:
  /// Indicates whether to use remote server authentication.
  const bool use_remote_server_;

  /// IP address of the remote authentication server.
  const std::string remote_server_ip_;

  /// Port number of the remote authentication server.
  const int remote_server_port_;

  /// Server list files (fptn-admin format).
  const std::string servers_file_;
  const std::string premium_servers_file_;
  const std::string censored_zone_servers_file_;

  /// HTTP client for sending requests to the remote authentication server.
  fptn::protocol::https::HttpsClientPtr http_api_client_;

  /// Local user manager for handling authentication using a local user file.
  fptn::common::user::CommonUserManagerPtr common_manager_;
};

using UserManagerSPtr = std::shared_ptr<UserManager>;
}  // namespace fptn::user
