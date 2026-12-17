#define __STDC_WANT_LIB_EXT1__ 1
#include <cstdio>

#if defined(__APPLE__) && defined(__arm64__)
#include <CommonCrypto/CommonDigest.h>
#include <crt_externs.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <grp.h>
#include <mach-o/dyld.h>
#include <membership.h>
#include <sys/acl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

#include "node.h"
#include "pilot-role-pins.h"

namespace {
constexpr size_t wire_max = 64 * 1024;
constexpr size_t input_max = 32 * 1024;
constexpr size_t module_max = 8 * 1024 * 1024;
constexpr size_t binary_max = 256 * 1024 * 1024;
using Bytes = std::vector<uint8_t>;

void require(bool accepted) {
  if (!accepted) throw std::runtime_error("refused");
}

class Fd {
 public:
  explicit Fd(int value) : value_(value) { require(value >= 0); }
  Fd(const Fd&) = delete;
  Fd& operator=(const Fd&) = delete;
  ~Fd() { close(value_); }
  int get() const { return value_; }
 private:
  int value_;
};

void check_acl(int fd) {
  errno = 0;
  const acl_t acl = acl_get_fd_np(fd, ACL_TYPE_EXTENDED);
  if (!acl) {
    require(errno == ENOENT);
    return;
  }
  bool deny_only = true;
  acl_entry_t entry;
  int cursor = ACL_FIRST_ENTRY;
  int found;
  while ((found = acl_get_entry(acl, cursor, &entry)) == 0) {
    cursor = ACL_NEXT_ENTRY;
    acl_tag_t type;
    if (acl_get_tag_type(entry, &type) != 0 || type != ACL_EXTENDED_DENY) {
      deny_only = false;
      break;
    }
  }
  acl_free(acl);
  require(deny_only && found != 0 && errno == EINVAL);
}

struct stat checked_file(int fd, bool directory) {
  struct stat observed {};
  require(fstat(fd, &observed) == 0 && observed.st_uid == 0 && !(observed.st_mode & (S_IWGRP | S_IWOTH)));
  require(directory ? S_ISDIR(observed.st_mode) : (S_ISREG(observed.st_mode) && observed.st_nlink == 1));
  check_acl(fd);
  return observed;
}

Bytes read_pinned(const std::string& path, size_t limit) {
  require(!path.empty() && path.front() == '/');
  int owner = open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  size_t position = 1;
  while (true) {
    Fd dir(owner);
    checked_file(dir.get(), true);
    const auto slash = path.find('/', position);
    const auto name = path.substr(position, slash - position);
    require(!name.empty() && name != "." && name != "..");
    if (slash != std::string::npos) {
      owner = openat(dir.get(), name.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
      position = slash + 1;
      continue;
    }
    Fd file(openat(dir.get(), name.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC));
    const auto observed = checked_file(file.get(), false);
    require(observed.st_size > 0 && static_cast<uint64_t>(observed.st_size) <= limit);
    Bytes bytes(static_cast<size_t>(observed.st_size));
    for (size_t read_length = 0; read_length < bytes.size();) {
      const auto count = read(file.get(), bytes.data() + read_length, bytes.size() - read_length);
      require(count > 0);
      read_length += static_cast<size_t>(count);
    }
    uint8_t extra;
    require(read(file.get(), &extra, 1) == 0);
    return bytes;
  }
}

std::string digest(const Bytes& data) {
  std::array<uint8_t, CC_SHA256_DIGEST_LENGTH> sum {};
  require(CC_SHA256(data.data(), static_cast<CC_LONG>(data.size()), sum.data()) != nullptr);
  constexpr std::string_view alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  std::string b64;
  unsigned accumulator = 0;
  unsigned bits = 0;
  for (const auto octet : sum) {
    accumulator = (accumulator << 8) | octet;
    bits += 8;
    while (bits >= 6) {
      bits -= 6;
      b64.push_back(alphabet[(accumulator >> bits) & 63]);
    }
  }
  if (bits) b64.push_back(alphabet[(accumulator << (6 - bits)) & 63]);
  return b64;
}

struct Wiped {
  explicit Wiped(size_t size) : bytes(size) {}
  ~Wiped() { memset_s(bytes.data(), bytes.size(), 0, bytes.size()); }
  Bytes bytes;
};

class Bridge {
 public:
  using Seat = int32_t (*)();
  using Key = int32_t (*)(uint32_t, const uint8_t*, size_t, const uint8_t*, size_t, const uint8_t*, size_t,
                          const uint8_t*, size_t, const uint8_t*, size_t, uint8_t*, size_t);
  using Input = int32_t (*)(uint8_t*, size_t, double);
  using Review = int32_t (*)(const uint8_t*, size_t, double);

  explicit Bridge(const std::string& path) : handle_(dlopen(path.c_str(), RTLD_NOW | RTLD_LOCAL | RTLD_FIRST)) { require(handle_ != nullptr); }
  Bridge(const Bridge&) = delete;
  Bridge& operator=(const Bridge&) = delete;
  ~Bridge() { dlclose(handle_); }
  template <typename Function> Function get(const char* name) const {
    auto symbol = dlsym(handle_, name);
    require(symbol != nullptr);
    return reinterpret_cast<Function>(symbol);
  }
 private:
  void* handle_;
};

struct Host {
  Bridge::Seat seat;
  Bridge::Key key;
  Bridge::Input input;
  Bridge::Review review;
  std::string trust_dir;
  std::string observed;
  std::string result;
};

using Call = const v8::FunctionCallbackInfo<v8::Value>&;

Host& state(Call args) {
  return *static_cast<Host*>(args.Data().As<v8::External>()->Value());
}

v8::Local<v8::String> text(v8::Isolate* isolate, std::string_view value) {
  return v8::String::NewFromUtf8(isolate, value.data(), v8::NewStringType::kNormal, static_cast<int>(value.size())).ToLocalChecked();
}

v8::Local<v8::Uint8Array> binary(v8::Isolate* isolate, const uint8_t* value, size_t size) {
  auto buffer = v8::ArrayBuffer::New(isolate, size);
  if (size != 0) std::memcpy(buffer->Data(), value, size);
  return v8::Uint8Array::New(buffer, 0, size);
}

Bytes argument(Call args, int index, size_t maximum) {
  require(index < args.Length() && args[index]->IsUint8Array());
  const auto view = args[index].As<v8::Uint8Array>();
  require(view->ByteLength() <= maximum);
  Bytes copy(view->ByteLength());
  require(view->CopyContents(copy.data(), copy.size()) == copy.size());
  return copy;
}

void fail(Call args) {
  auto isolate = args.GetIsolate();
  isolate->ThrowException(v8::Exception::Error(text(isolate, "Pilot boundary refused")));
}

void key_operation(Call args) {
  try {
    require(args.Length() == 6 && args[0]->IsUint32());
    const auto opcode = args[0].As<v8::Uint32>()->Value();
    require(opcode <= 3);
    const auto metadata = argument(args, 1, 2048);
    const auto first = argument(args, 2, wire_max);
    const auto second = argument(args, 3, wire_max);
    const auto third = argument(args, 4, wire_max);
    const auto fourth = argument(args, 5, wire_max);
    Wiped output(wire_max);
    const auto length = state(args).key(opcode, metadata.data(), metadata.size(), first.data(), first.size(), second.data(), second.size(),
                                        third.data(), third.size(), fourth.data(), fourth.size(), output.bytes.data(), output.bytes.size());
    if (length < 0) {
      args.GetReturnValue().Set(length);
      return;
    }
    require(static_cast<size_t>(length) <= output.bytes.size());
    args.GetReturnValue().Set(binary(args.GetIsolate(), output.bytes.data(), static_cast<size_t>(length)));
  } catch (...) { fail(args); }
}

void protected_input(Call args) {
  try {
    require(args.Length() == 2 && args[0]->IsUint32() && args[1]->IsNumber() && isatty(STDIN_FILENO));
    const auto capacity = args[0].As<v8::Uint32>()->Value();
    require(capacity > 0 && capacity <= input_max);
    Wiped output(capacity);
    const auto size = state(args).input(output.bytes.data(), capacity, args[1].As<v8::Number>()->Value());
    require(size > 0 && static_cast<size_t>(size) <= capacity);
    args.GetReturnValue().Set(binary(args.GetIsolate(), output.bytes.data(), static_cast<size_t>(size)));
  } catch (...) { fail(args); }
}

void review(Call args) {
  try {
    require(args.Length() == 2 && args[1]->IsNumber());
    const auto display = argument(args, 0, wire_max);
    args.GetReturnValue().Set(state(args).review(display.data(), display.size(), args[1].As<v8::Number>()->Value()) == 1);
  } catch (...) { fail(args); }
}

void snapshot(Call args) {
  try {
    auto& host = state(args);
    require(host.seat() == 1);
    auto isolate = args.GetIsolate();
    const auto context = isolate->GetCurrentContext();
    auto out = v8::Object::New(isolate);
    for (const auto name : {"trust", "admission", "current"}) {
      const auto data = read_pinned(host.trust_dir + name + ".json", wire_max);
      require(out->Set(context, text(isolate, name), binary(isolate, data.data(), data.size())).FromMaybe(false));
    }
    const auto now = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count();
    require(out->Set(context, text(isolate, "now"), v8::Number::New(isolate, static_cast<double>(now))).FromMaybe(false));
    require(out->Set(context, text(isolate, "observed"), text(isolate, host.observed)).FromMaybe(false));
    args.GetReturnValue().Set(out);
  } catch (...) { fail(args); }
}

void command(Call args) {
  try {
    const auto data = read_pinned(state(args).trust_dir + "command.json", wire_max);
    args.GetReturnValue().Set(binary(args.GetIsolate(), data.data(), data.size()));
  } catch (...) { fail(args); }
}

void finish(Call args) {
  try {
    auto& host = state(args);
    require(host.result.empty());
    const auto output = argument(args, 0, wire_max + wire_max / 2);
    require(!output.empty() && std::find(output.begin(), output.end(), '\n') == output.end());
    host.result.assign(output.begin(), output.end());
  } catch (...) { fail(args); }
}

constexpr std::string_view module_prefix = R"JS(
'use strict';
const require = (name) => {
  if (name !== 'node:crypto' && name !== 'crypto') throw new Error('Unsupported builtin');
  return nativeRequire('crypto');
};
const module = { exports: {} };
(function (require, module, exports) {
)JS";

constexpr std::string_view module_suffix = R"JS(
})(require, module, module.exports);
const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: true });
const empty = new Uint8Array();
const ops = Object.freeze({ create: 0, describe: 1, sign: 2, open: 3 });
const failures = Object.freeze(['invalid_input','wrong_scope_or_purpose','lost_handle','assurance_floor','operation_refused']);
const provider = Object.freeze({
  snapshot() { const snap = bridge.snapshot(); return { ...snap, observed: JSON.parse(snap.observed) }; },
  readProtectedInput(maximum, deadline) { return bridge.protectedInput(maximum, deadline); },
  confirmReview(message, deadline) { return bridge.review(message, deadline); },
  async perform({ operation, bytes, input, ...scope }) {
    const opcode = ops[operation];
    const value = bridge.key(opcode, encoder.encode(JSON.stringify(scope)),
      bytes ?? input?.enc ?? empty, input?.wrappedKey ?? empty, input?.info ?? empty, input?.aad ?? empty);
    if (typeof value === 'number') return { ok: false, error: failures[-1 - value] ?? 'operation_refused' };
    if (opcode < 2) return { ok: true, value: JSON.parse(decoder.decode(value)) };
    return { ok: true, value };
  },
});
return module.exports.runV7InstalledRole(bridge.command(), provider).then(result => bridge.finish(encoder.encode(JSON.stringify(result))));
)JS";

using node::EnvironmentFlags::Flags;

int run_node(Host& host, const std::string& source) {
  const auto init = node::InitializeOncePerProcess({node::GetAnonymousMainPath()}, {
    node::ProcessFlags::kDisableNodeOptionsEnv, node::ProcessFlags::kDisableCLIOptions,
  });
  if (init->early_return()) return 3;
  const int code = [&]() {
    std::vector<std::string> errors;
    const auto flags = static_cast<Flags>(node::EnvironmentFlags::kNoNativeAddons | node::EnvironmentFlags::kNoGlobalSearchPaths |
        node::EnvironmentFlags::kNoRegisterESMLoader | node::EnvironmentFlags::kNoCreateInspector | node::EnvironmentFlags::kNoStartDebugSignalHandler);
    auto runtime = node::CommonEnvironmentSetup::Create(init->platform(), &errors, init->args(), init->exec_args(), flags);
    if (!runtime) return 3;
    auto isolate = runtime->isolate();
    v8::Locker locker(isolate);
    v8::Isolate::Scope isolate_scope(isolate);
    v8::HandleScope handles(isolate);
    const auto context = runtime->context();
    v8::Context::Scope context_scope(context);
    v8::TryCatch boundary(isolate);
    auto native = v8::Object::New(isolate);
    const auto data = v8::External::New(isolate, &host);
    const std::pair<const char*, v8::FunctionCallback> functions[] = {
      {"key", key_operation}, {"protectedInput", protected_input}, {"review", review}, {"snapshot", snapshot},
      {"command", command}, {"finish", finish},
    };
    for (const auto& entry : functions) {
      v8::Local<v8::Function> callable;
      if (!v8::Function::New(context, entry.second, data).ToLocal(&callable) ||
          !native->Set(context, text(isolate, entry.first), callable).FromMaybe(false)) return 3;
    }
    const auto started = node::LoadEnvironment(runtime->env(), [&](const node::StartExecutionCallbackInfo& execution) -> v8::MaybeLocal<v8::Value> {
      v8::ScriptCompiler::Source module(text(isolate, source));
      v8::Local<v8::String> names[] = {text(isolate, "nativeRequire"), text(isolate, "bridge")};
      v8::Local<v8::Function> closure;
      if (!v8::ScriptCompiler::CompileFunction(context, &module, 2, names).ToLocal(&closure)) return {};
      v8::Local<v8::Value> parameters[] = {execution.native_require, native};
      return closure->Call(context, v8::Undefined(isolate), 2, parameters);
    });
    if (started.IsEmpty() || boundary.HasCaught()) return 3;
    if (node::SpinEventLoop(runtime->env()).FromMaybe(3) != 0 || host.result.empty()) return 3;
    return host.result == R"({"ok":false,"error":"refused"})" ? 2 : (host.result == R"({"ok":false,"error":"stopped"})" ? 3 : 0);
  }();
  node::TearDownOncePerProcess();
  return code;
}

int host_main(int argc) {
  require(argc == 1 && getuid() == PILOT_UID && geteuid() == PILOT_UID && isatty(STDIN_FILENO) && tcgetpgrp(STDIN_FILENO) == getpgrp());
  const auto admin = getgrnam("admin");
  uuid_t user_id, admin_id;
  int administrator = 1;
  require(admin && mbr_uid_to_uuid(getuid(), user_id) == 0 && mbr_gid_to_uuid(admin->gr_gid, admin_id) == 0 &&
      mbr_check_membership(user_id, admin_id, &administrator) == 0 && administrator == 0);
  umask(0077);
  static char* empty_environment[] = {nullptr};
  *_NSGetEnviron() = empty_environment;
  const struct rlimit no_core {0, 0};
  require(setrlimit(RLIMIT_CORE, &no_core) == 0);
  const std::string role = PILOT_ROLE;
  const std::string base = "/Library/Application Support/ztab-v7-pilot/" + role + "/";
  std::array<char, 4096> path {};
  uint32_t path_size = static_cast<uint32_t>(path.size());
  require(_NSGetExecutablePath(path.data(), &path_size) == 0 && base + "host" == path.data());
  const auto host_digest = digest(read_pinned(base + "host", binary_max));
  const auto bridge_path = base + "bridge.dylib";
  require(digest(read_pinned(bridge_path, binary_max)) == PILOT_BRIDGE);
  const auto module = read_pinned(base + "role.cjs", module_max);
  require(digest(module) == PILOT_MODULE);
  Bridge bridge(bridge_path);
  const auto seat = bridge.get<Bridge::Seat>("ztab_pilot_seat_v1");
  require(seat() == 1);
  const std::string observed = "{\"role\":\"" + role + "\",\"binding\":" PILOT_BINDING ",\"artifact\":{\"platform\":\"macos-arm64\","
      "\"abi\":\"ztab-v7-installed-role-1\",\"sequence\":" PILOT_SEQUENCE ",\"host\":\"" + host_digest +
      "\",\"bridge\":\"" PILOT_BRIDGE "\",\"module\":\"" PILOT_MODULE "\"}}";
  Host host{seat, bridge.get<Bridge::Key>("ztab_pilot_key_v1"), bridge.get<Bridge::Input>("ztab_pilot_input_v1"),
            bridge.get<Bridge::Review>("ztab_pilot_review_v1"), "/Library/Application Support/ztab-v7-pilot-trust/" + role + "/", observed, {}};
  const std::string script = std::string(module_prefix) + std::string(module.begin(), module.end()) + std::string(module_suffix);
  const auto result = run_node(host, script);
  if (result == 0) require(!host.result.empty() && std::puts(host.result.c_str()) >= 0 && std::fflush(stdout) == 0);
  return result;
}
}

int main(int argc, char**) {
  try {
    const auto result = host_main(argc);
    if (result != 0) std::fputs("PILOT REFUSED OR STOPPED\n", stderr);
    return result;
  } catch (...) {
    std::fputs("PILOT STOPPED\n", stderr);
    return 3;
  }
}
#else
int main() {
  std::fputs("PILOT UNSUPPORTED\n", stderr);
  return 3;
}
#endif
