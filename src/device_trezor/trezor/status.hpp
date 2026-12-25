// Copyright (c) 2026, The Monero Project
//
// All rights reserved.
//
// Redistribution and use in source and binary forms, with or without modification, are
// permitted provided that the following conditions are met:
//
// 1. Redistributions of source code must retain the above copyright notice, this list of
//    conditions and the following disclaimer.
//
// 2. Redistributions in binary form must reproduce the above copyright notice, this list
//    of conditions and the following disclaimer in the documentation and/or other
//    materials provided with the distribution.
//
// 3. Neither the name of the copyright holder nor the names of its contributors may be
//    used to endorse or promote products derived from this software without specific
//    prior written permission.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY
// EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
// MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL
// THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
// SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO,
// PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
// INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT,
// STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF
// THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

#ifndef MONERO_DEVICE_TREZOR_STATUS_HPP
#define MONERO_DEVICE_TREZOR_STATUS_HPP

#include <functional>
#include <mutex>
#include <string>

#include "misc_log_ex.h"

namespace hw {
namespace trezor {

/**
 * User-facing progress messages from deep inside the transports.
 *
 * Connecting to a Trezor over Bluetooth is a long sequence - scan, bond with
 * Windows, open a secure channel, pair with the app, open a session - and
 * several steps wait on the user doing something on the device. The layers that
 * know which step is running (the WinRT backend, the THP protocol) have no
 * route to the GUI, so they report here and whoever owns the device forwards it
 * to the wallet callback. Messages are complete instructions written for the
 * user, not log lines.
 */
using status_sink = std::function<void(const std::string &)>;

namespace detail {
inline std::mutex &status_mutex() { static std::mutex m; return m; }
inline status_sink &status_sink_ref() { static status_sink s; return s; }
}

inline void set_status_sink(status_sink sink) {
  std::lock_guard<std::mutex> lock(detail::status_mutex());
  detail::status_sink_ref() = std::move(sink);
}

inline void report_status(const std::string &message) {
  MINFO("Trezor status: " << message);
  status_sink sink;
  {
    std::lock_guard<std::mutex> lock(detail::status_mutex());
    sink = detail::status_sink_ref();
  }
  if (!sink) return;
  try {
    sink(message);
  } catch (...) {
    // Progress reporting must never be the reason a connection fails.
  }
}

} // namespace trezor
} // namespace hw

#endif // MONERO_DEVICE_TREZOR_STATUS_HPP
