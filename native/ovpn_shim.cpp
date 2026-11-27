// C++ shim that subclasses the OpenVPN3 core ClientAPI and exposes the C ABI
// declared in ovpn_ffi.h, using a userspace memory TUN backend
// (OPENVPN_EXTERNAL_TUN_FACTORY) so no TAP/DCO driver, administrator privilege,
// or OS route modification is required.

#include "ovpncli.hpp"

#ifndef OPENVPN_LOG
#define OPENVPN_LOG_CLASS openvpn::ClientAPI::LogReceiver
#define OPENVPN_LOG_INFO openvpn::ClientAPI::LogInfo
#include <openvpn/log/logthread.hpp>
#endif

#include <openvpn/io/io.hpp>
#include <openvpn/addr/ipv4.hpp>
#include <openvpn/common/options.hpp>
#include <openvpn/tun/client/tunbase.hpp>
#include <openvpn/tun/extern/config.hpp>

#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <exception>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

#include "ovpn_ffi.h"

using namespace openvpn;
using namespace openvpn::ClientAPI;

namespace {

char *dup_cstr(const std::string &s)
{
    char *p = static_cast<char *>(std::malloc(s.size() + 1));
    if (p)
        std::memcpy(p, s.c_str(), s.size() + 1);
    return p;
}

int netmask_to_prefix_len(const std::string &mask_str)
{
    try
    {
        const IPv4::Addr mask = IPv4::Addr::from_string(mask_str);
        std::uint32_t bits = mask.to_uint32();
        int prefix = 0;
        while (bits & 0x80000000u)
        {
            ++prefix;
            bits <<= 1;
        }
        return prefix > 0 ? prefix : 24;
    }
    catch (...)
    {
        return 24;
    }
}

class MemoryTunClient;

// Thread-safe bridge between Rust (calling ovpn_client_send_packet from any
// thread) and the active MemoryTunClient living on OpenVPN3's io_context thread.
struct MemoryTunBridge
{
    std::mutex mu;
    openvpn_io::io_context *io = nullptr;
    MemoryTunClient *active_tun = nullptr;
    std::uint64_t generation = 0;
};

class MemoryTunFactory;

class MemoryTunClient : public TunClient
{
  public:
    MemoryTunClient(openvpn_io::io_context &io_context_arg,
                    TunClientParent &parent_arg,
                    const ExternalTun::Config &conf_arg,
                    std::shared_ptr<MemoryTunBridge> bridge_arg,
                    void *user_arg,
                    ovpn_tun_up_cb tun_up_cb_arg,
                    ovpn_pkt_cb pkt_cb_arg)
        : io_context_(io_context_arg),
          parent_(parent_arg),
          conf_(conf_arg),
          bridge_(std::move(bridge_arg)),
          user_(user_arg),
          tun_up_cb_(tun_up_cb_arg),
          pkt_cb_(pkt_cb_arg),
          mtu_(conf_arg.tun_prop.mtu > 0 ? conf_arg.tun_prop.mtu : 1500)
    {
    }

    ~MemoryTunClient() override
    {
        detach();
    }

    void tun_start(const OptionList &opt, TransportClient &, CryptoDCSettings &) override
    {
        stopped_ = false;
        prefix_len_ = 24;
        vpn_ip4_.clear();
        vpn_gw4_.clear();
        mtu_ = conf_.tun_prop.mtu > 0 ? conf_.tun_prop.mtu : 1500;

        if (const Option *ifconfig = opt.get_ptr("ifconfig"))
        {
            if (ifconfig->size() >= 2)
                vpn_ip4_ = ifconfig->get(1, 64);
            if (ifconfig->size() >= 3)
                prefix_len_ = netmask_to_prefix_len(ifconfig->get(2, 64));
        }

        if (const Option *gw = opt.get_ptr("route-gateway"))
        {
            if (gw->size() >= 2)
                vpn_gw4_ = gw->get(1, 64);
        }
        if (vpn_gw4_.empty())
            vpn_gw4_ = vpn_ip4_;

        if (const Option *mtu_opt = opt.get_ptr("tun-mtu"))
        {
            if (mtu_opt->size() >= 2)
            {
                try
                {
                    int parsed = std::stoi(mtu_opt->get(1, 32));
                    if (parsed >= 576 && parsed <= 9000)
                        mtu_ = parsed;
                }
                catch (...)
                {
                }
            }
        }

        {
            std::lock_guard<std::mutex> lock(bridge_->mu);
            bridge_->io = &io_context_;
            bridge_->active_tun = this;
            ++bridge_->generation;
        }

        if (tun_up_cb_)
            tun_up_cb_(user_, vpn_ip4_.c_str(), prefix_len_, vpn_gw4_.c_str(), mtu_);

        parent_.tun_connected();
    }

    bool tun_send(BufferAllocated &buf) override
    {
        if (stopped_)
            return false;
        if (conf_.stats)
        {
            conf_.stats->inc_stat(SessionStats::TUN_BYTES_OUT, buf.size());
            conf_.stats->inc_stat(SessionStats::TUN_PACKETS_OUT, 1);
        }
        if (pkt_cb_ && buf.size() > 0)
            pkt_cb_(user_, buf.c_data(), buf.size());
        return true;
    }

    void inject_from_rust(const std::vector<std::uint8_t> &pkt)
    {
        if (stopped_ || pkt.empty())
            return;
        BufferAllocated buf;
        if (conf_.frame)
            conf_.frame->prepare(Frame::READ_TUN, buf);
        else
            buf.init(pkt.size() + 256, BufAllocFlags::NO_FLAGS);
        buf.write(pkt.data(), pkt.size());
        if (conf_.stats)
        {
            conf_.stats->inc_stat(SessionStats::TUN_BYTES_IN, buf.size());
            conf_.stats->inc_stat(SessionStats::TUN_PACKETS_IN, 1);
        }
        parent_.tun_recv(buf);
    }

    std::string tun_name() const override
    {
        return "memory-tun";
    }

    std::string vpn_ip4() const override
    {
        return vpn_ip4_;
    }

    std::string vpn_ip6() const override
    {
        return "";
    }

    std::string vpn_gw4() const override
    {
        return vpn_gw4_;
    }

    int vpn_mtu() const override
    {
        return mtu_;
    }

    void set_disconnect() override
    {
        detach();
    }

    void stop() override
    {
        detach();
    }

  private:
    void detach()
    {
        stopped_ = true;
        std::lock_guard<std::mutex> lock(bridge_->mu);
        if (bridge_->active_tun == this)
        {
            bridge_->active_tun = nullptr;
            bridge_->io = nullptr;
            ++bridge_->generation;
        }
    }

    openvpn_io::io_context &io_context_;
    TunClientParent &parent_;
    ExternalTun::Config conf_;
    std::shared_ptr<MemoryTunBridge> bridge_;
    void *user_;
    ovpn_tun_up_cb tun_up_cb_;
    ovpn_pkt_cb pkt_cb_;
    std::string vpn_ip4_;
    std::string vpn_gw4_;
    int prefix_len_ = 24;
    int mtu_ = 1500;
    bool stopped_ = false;
};

class MemoryTunFactory : public TunClientFactory
{
  public:
    MemoryTunFactory(const ExternalTun::Config &conf,
                     std::shared_ptr<MemoryTunBridge> bridge,
                     void *user,
                     ovpn_tun_up_cb tun_up_cb,
                     ovpn_pkt_cb pkt_cb)
        : conf_(conf),
          bridge_(std::move(bridge)),
          user_(user),
          tun_up_cb_(tun_up_cb),
          pkt_cb_(pkt_cb)
    {
    }

    TunClient::Ptr new_tun_client_obj(openvpn_io::io_context &io_context,
                                      TunClientParent &parent,
                                      TransportClient *) override
    {
        return TunClient::Ptr(
            new MemoryTunClient(io_context, parent, conf_, bridge_, user_, tun_up_cb_, pkt_cb_));
    }

    bool supports_epoch_data() override
    {
        return true;
    }

  private:
    ExternalTun::Config conf_;
    std::shared_ptr<MemoryTunBridge> bridge_;
    void *user_;
    ovpn_tun_up_cb tun_up_cb_;
    ovpn_pkt_cb pkt_cb_;
};

class FfiClient : public OpenVPNClient
{
  public:
    FfiClient(void *user,
              ovpn_log_cb log_cb,
              ovpn_event_cb event_cb,
              ovpn_tun_up_cb tun_up_cb,
              ovpn_pkt_cb pkt_cb,
              std::shared_ptr<MemoryTunBridge> bridge)
        : user_(user),
          log_cb_(log_cb),
          event_cb_(event_cb),
          tun_up_cb_(tun_up_cb),
          pkt_cb_(pkt_cb),
          bridge_(std::move(bridge))
    {
    }

    TunClientFactory *new_tun_factory(const ExternalTun::Config &conf,
                                      const OptionList &) override
    {
        return new MemoryTunFactory(conf, bridge_, user_, tun_up_cb_, pkt_cb_);
    }

    void event(const Event &ev) override
    {
        if (event_cb_)
            event_cb_(user_, ev.error ? 1 : 0, ev.fatal ? 1 : 0, ev.name.c_str(), ev.info.c_str());
    }

    void acc_event(const AppCustomControlMessageEvent &) override
    {
    }

    void log(const LogInfo &li) override
    {
        if (log_cb_)
            log_cb_(user_, li.text.c_str());
    }

    void external_pki_cert_request(ExternalPKICertRequest &req) override
    {
        req.error = true;
        req.errorText = "external PKI is not supported by this client";
    }

    void external_pki_sign_request(ExternalPKISignRequest &req) override
    {
        req.error = true;
        req.errorText = "external PKI is not supported by this client";
    }

    bool pause_on_connection_timeout() override
    {
        return false;
    }

  private:
    void *user_;
    ovpn_log_cb log_cb_;
    ovpn_event_cb event_cb_;
    ovpn_tun_up_cb tun_up_cb_;
    ovpn_pkt_cb pkt_cb_;
    std::shared_ptr<MemoryTunBridge> bridge_;
};

} // namespace

// Holds the client plus an OpenVPNClientHelper, whose lifetime keeps the core
// InitProcess (crypto/process init) alive for as long as the client exists.
struct ovpn_client
{
    OpenVPNClientHelper helper;
    std::shared_ptr<MemoryTunBridge> bridge;
    FfiClient client;

    ovpn_client(void *user,
                ovpn_log_cb log_cb,
                ovpn_event_cb event_cb,
                ovpn_tun_up_cb tun_up_cb,
                ovpn_pkt_cb pkt_cb)
        : bridge(std::make_shared<MemoryTunBridge>()),
          client(user, log_cb, event_cb, tun_up_cb, pkt_cb, bridge)
    {
    }
};

extern "C" {

ovpn_client *ovpn_client_new(void *user,
                             ovpn_log_cb log_cb,
                             ovpn_event_cb event_cb,
                             ovpn_tun_up_cb tun_up_cb,
                             ovpn_pkt_cb pkt_cb)
{
    try
    {
        return new ovpn_client(user, log_cb, event_cb, tun_up_cb, pkt_cb);
    }
    catch (...)
    {
        return nullptr;
    }
}

void ovpn_client_free(ovpn_client *client)
{
    delete client;
}

int ovpn_client_prepare(ovpn_client *client,
                        const char *profile,
                        const char *username,
                        const char *password,
                        const char *const *peer_keys,
                        const char *const *peer_vals,
                        int peer_count,
                        char **msg_out)
{
    if (msg_out)
        *msg_out = nullptr;
    if (!client)
        return 1;
    try
    {
        Config config;
        config.content = profile ? profile : "";
        config.guiVersion = "xmu_secure_link 0.2";
        config.info = true;
        config.echo = true;
        config.tunPersist = false;
        config.dco = false;
        // SecureLink authenticates with username/password only (server CA, no
        // client cert/key), so suppress the client cert to avoid the core
        // treating the profile as an external-PKI profile.
        config.disableClientCert = true;
        for (int i = 0; i < peer_count; ++i)
        {
            const char *k = peer_keys ? peer_keys[i] : nullptr;
            const char *v = peer_vals ? peer_vals[i] : nullptr;
            if (k)
                config.peerInfo.emplace_back(k, v ? v : "");
        }

        EvalConfig eval = client->client.eval_config(config);
        if (eval.error)
        {
            if (msg_out)
                *msg_out = dup_cstr(eval.message);
            return 1;
        }

        if (!eval.autologin)
        {
            ProvideCreds creds;
            creds.username = username ? username : "";
            creds.password = password ? password : "";
            Status st = client->client.provide_creds(creds);
            if (st.error)
            {
                if (msg_out)
                    *msg_out = dup_cstr(st.message.empty() ? st.status : st.message);
                return 1;
            }
        }
        return 0;
    }
    catch (const std::exception &e)
    {
        if (msg_out)
            *msg_out = dup_cstr(e.what());
        return 1;
    }
}

int ovpn_client_connect(ovpn_client *client, char **msg_out)
{
    if (msg_out)
        *msg_out = nullptr;
    if (!client)
        return 1;
    try
    {
        Status st = client->client.connect();
        if (st.error)
        {
            if (msg_out)
                *msg_out = dup_cstr(st.message.empty() ? st.status : st.message);
            return 1;
        }
        return 0;
    }
    catch (const std::exception &e)
    {
        if (msg_out)
            *msg_out = dup_cstr(e.what());
        return 1;
    }
}

int ovpn_client_send_packet(ovpn_client *client, const uint8_t *data, size_t len)
{
    if (!client || !data || len == 0)
        return 1;
    try
    {
        std::shared_ptr<MemoryTunBridge> bridge = client->bridge;
        openvpn_io::io_context *io = nullptr;
        std::uint64_t gen = 0;
        {
            std::lock_guard<std::mutex> lock(bridge->mu);
            if (!bridge->io || !bridge->active_tun)
                return 1;
            io = bridge->io;
            gen = bridge->generation;
        }
        std::vector<std::uint8_t> pkt(data, data + len);
        openvpn_io::post(*io, [bridge, gen, pkt = std::move(pkt)]() {
            MemoryTunClient *tun = nullptr;
            {
                std::lock_guard<std::mutex> lock(bridge->mu);
                if (bridge->generation != gen || !bridge->active_tun)
                    return;
                tun = bridge->active_tun;
            }
            tun->inject_from_rust(pkt);
        });
        return 0;
    }
    catch (...)
    {
        return 1;
    }
}

void ovpn_client_stop(ovpn_client *client)
{
    if (!client)
        return;
    try
    {
        client->client.stop();
    }
    catch (...)
    {
    }
}

char *ovpn_platform(void)
{
    try
    {
        return dup_cstr(OpenVPNClientHelper::platform());
    }
    catch (...)
    {
        return nullptr;
    }
}

void ovpn_string_free(char *s)
{
    std::free(s);
}

} // extern "C"
