#include "cmss_config.h"

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cctype>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <map>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace fs = std::filesystem;

namespace {

struct instance_config {
  bool seen = false;
  std::string protocol;
  std::string host;
  uint16_t port = 0;
  bool has_port = false;
  uint16_t source_port = 0;
  bool has_source_port = false;
  std::string input_dir;
  std::string fuzzer;
  std::string target;
  std::string cleanup_script;
  std::string state_file;
  std::vector<std::string> fuzzer_args;
  std::vector<std::string> target_args;
  std::vector<std::string> resources;
  std::vector<std::pair<std::string, std::string>> env;
};

struct run_config {
  int instances = 0;
  bool has_instances = false;
  std::string adapter;
  std::vector<instance_config> items;
};

std::string trim(const std::string &s) {
  size_t start = 0;
  while (start < s.size() && std::isspace(static_cast<unsigned char>(s[start]))) ++start;
  size_t end = s.size();
  while (end > start && std::isspace(static_cast<unsigned char>(s[end - 1]))) --end;
  return s.substr(start, end - start);
}

bool parse_strict_int(const std::string &text, long min_val, long max_val, long &out) {
  if (text.empty()) return false;
  for (unsigned char ch : text) {
    if (!std::isdigit(ch)) return false;
  }
  errno = 0;
  char *end = nullptr;
  long value = std::strtol(text.c_str(), &end, 10);
  if (errno || !end || *end != '\0' || value < min_val || value > max_val) return false;
  out = value;
  return true;
}

bool valid_ipv4(const std::string &host) {
  if (host.empty() || host.size() >= CMSS_ENDPOINT_HOST_SIZE) return false;
  struct in_addr addr{};
  return inet_pton(AF_INET, host.c_str(), &addr) == 1;
}

bool check_dir_readable(const std::string &path, std::string &err) {
  struct stat st{};
  if (stat(path.c_str(), &st) != 0) {
    err = "cannot stat directory '" + path + "': " + std::strerror(errno);
    return false;
  }
  if (!S_ISDIR(st.st_mode)) {
    err = "path is not a directory: '" + path + "'";
    return false;
  }
  if (access(path.c_str(), R_OK | X_OK) != 0) {
    err = "directory is not readable/traversable '" + path + "': " + std::strerror(errno);
    return false;
  }
  return true;
}

bool check_regular_executable(const std::string &path, const char *label, std::string &err) {
  struct stat st{};
  if (stat(path.c_str(), &st) != 0) {
    err = std::string(label) + " not found '" + path + "': " + std::strerror(errno);
    return false;
  }
  if (!S_ISREG(st.st_mode)) {
    err = std::string(label) + " is not a regular file: '" + path + "'";
    return false;
  }
  if (access(path.c_str(), X_OK) != 0) {
    err = std::string(label) + " is not executable '" + path + "': " + std::strerror(errno);
    return false;
  }
  return true;
}

fs::path normalize_path(const std::string &raw) {
  std::error_code ec;
  fs::path p(raw);
  fs::path abs = fs::absolute(p, ec);
  if (ec) abs = p;
  fs::path canon = fs::weakly_canonical(abs, ec);
  fs::path norm = ec ? abs.lexically_normal() : canon.lexically_normal();
  while (norm != norm.root_path() && norm.filename().empty()) {
    norm = norm.parent_path();
  }
  return norm;
}

bool paths_overlap(const fs::path &a, const fs::path &b) {
  auto ita = a.begin();
  auto itb = b.begin();
  while (ita != a.end() && itb != b.end()) {
    if (*ita != *itb) return false;
    ++ita;
    ++itb;
  }
  return true;
}

bool path_is_within(const fs::path &child, const fs::path &parent) {
  auto c = child.begin();
  for (const auto &part : parent) {
    if (c == child.end() || *c != part) return false;
    ++c;
  }
  return true;
}

bool check_state_paths(const run_config &cfg, std::string &err) {
  std::vector<fs::path> reserved;
  for (const char *name : {"master", "master.log", "cvg_map", "cvg_map.partial",
                           "cvg_map.tmp", "cvg_map.partial.tmp", ".cmss-task.lock"}) {
    reserved.push_back(normalize_path(name));
  }
  for (int sid = 0; sid < cfg.instances; ++sid) {
    reserved.push_back(normalize_path("fuzzer" + std::to_string(sid)));
    reserved.push_back(normalize_path("slave" + std::to_string(sid) + ".log"));
  }
  for (int sid = 0; sid < cfg.instances; ++sid) {
    if (cfg.items[sid].state_file.empty()) continue;
    fs::path state = normalize_path(cfg.items[sid].state_file);
    auto conflict = [&](const fs::path &other) {
      err = "state_file conflict in instance " + std::to_string(sid) + ": '" +
            state.string() + "' overlaps '" + other.string() + "'";
      return false;
    };
    for (const auto &path : reserved) if (paths_overlap(state, path)) return conflict(path);
    for (int peer = 0; peer < cfg.instances; ++peer) {
      const auto &inst = cfg.items[peer];
      fs::path input = normalize_path(inst.input_dir);
      if (paths_overlap(state, input)) return conflict(input);
      for (const auto &resource : inst.resources) {
        fs::path path = normalize_path(resource);
        // A new state file may live inside its own work directory, but cannot
        // replace that directory or create an ancestor of a declared resource.
        if (paths_overlap(state, path) &&
            (peer != sid || path_is_within(path, state))) return conflict(path);
      }
      if (peer != sid && !inst.state_file.empty()) {
        fs::path other_state = normalize_path(inst.state_file);
        if (paths_overlap(state, other_state)) return conflict(other_state);
      }
    }
  }
  return true;
}

bool is_reserved_fuzzer_flag(const std::string &arg) {
  if (arg.size() < 2 || arg[0] != '-') return false;
  char opt = arg[1];
  return opt == 'i' || opt == 'N' || opt == 'l' || opt == 'c' || opt == 'o';
}

bool has_rtsp_protocol_flag(const std::vector<std::string> &args) {
  for (size_t i = 0; i < args.size(); ++i) {
    if (args[i] == "-P" && i + 1 < args.size() && args[i + 1] == "RTSP") return true;
    if (args[i] == "-PRTSP") return true;
  }
  return false;
}

bool probe_endpoint(const std::string &protocol, const std::string &host, uint16_t port,
                    bool is_tcp_listener, std::string &err) {
  int sock_type = (protocol == "tcp") ? SOCK_STREAM : SOCK_DGRAM;
  int fd = socket(AF_INET, sock_type | SOCK_CLOEXEC, 0);
  if (fd < 0) {
    err = std::string("socket failed: ") + std::strerror(errno);
    return false;
  }
  if (is_tcp_listener) {
    int one = 1;
    if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) != 0) {
      int saved = errno;
      close(fd);
      err = std::string("setsockopt(SO_REUSEADDR) failed: ") + std::strerror(saved);
      return false;
    }
  }
  struct sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_port = htons(port);
  if (inet_pton(AF_INET, host.c_str(), &addr.sin_addr) != 1) {
    close(fd);
    err = "invalid IPv4 host '" + host + "'";
    return false;
  }
  if (bind(fd, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)) != 0) {
    int saved = errno;
    close(fd);
    err = "bind preflight failed for " + protocol + "://" + host + ":" + std::to_string(port) +
          ": " + std::strerror(saved);
    return false;
  }
  if (is_tcp_listener && listen(fd, 1) != 0) {
    int saved = errno;
    close(fd);
    err = "listen preflight failed for " + protocol + "://" + host + ":" + std::to_string(port) +
          ": " + std::strerror(saved);
    return false;
  }
  close(fd);
  return true;
}

bool parse_and_validate_config(const std::string &path, run_config &cfg, std::string &err) {
  std::ifstream input(path);
  if (!input.is_open()) {
    err = "cannot open config file '" + path + "': " + std::strerror(errno);
    return false;
  }

  bool in_task = false;
  bool seen_task = false;
  int cur_instance = -1;
  std::set<int> seen_instances;
  std::map<int, instance_config> parsed_instances;

  std::string raw_line;
  int line_no = 0;
  while (std::getline(input, raw_line)) {
    ++line_no;
    std::string line = trim(raw_line);
    if (line.empty() || line[0] == '#' || line[0] == ';') continue;

    if (line.front() == '[') {
      if (line.back() != ']') {
        err = "malformed section header at line " + std::to_string(line_no);
        return false;
      }
      std::string section = trim(line.substr(1, line.size() - 2));
      if (section == "task") {
        if (seen_task) {
          err = "duplicate [task] section at line " + std::to_string(line_no);
          return false;
        }
        seen_task = true;
        in_task = true;
        cur_instance = -1;
      } else if (section.rfind("instance.", 0) == 0) {
        long idx = -1;
        if (!parse_strict_int(section.substr(9), 0, MAX_PROCESS_CNT - 1, idx)) {
          err = "invalid instance section '" + section + "' at line " + std::to_string(line_no);
          return false;
        }
        int instance_id = static_cast<int>(idx);
        if (!seen_instances.insert(instance_id).second) {
          err = "duplicate [instance." + std::to_string(instance_id) + "] section at line " +
                std::to_string(line_no);
          return false;
        }
        in_task = false;
        cur_instance = instance_id;
        parsed_instances[instance_id].seen = true;
      } else {
        err = "unknown section [" + section + "] at line " + std::to_string(line_no);
        return false;
      }
      continue;
    }

    if (!in_task && cur_instance < 0) {
      err = "key-value outside any section at line " + std::to_string(line_no);
      return false;
    }
    size_t eq = line.find('=');
    if (eq == std::string::npos) {
      err = "expected key=value at line " + std::to_string(line_no);
      return false;
    }
    std::string key = trim(line.substr(0, eq));
    std::string val = trim(line.substr(eq + 1));
    if (key.empty()) {
      err = "empty key at line " + std::to_string(line_no);
      return false;
    }

    if (in_task) {
      if (key == "instances") {
        if (cfg.has_instances) {
          err = "duplicate task key 'instances' at line " + std::to_string(line_no);
          return false;
        }
        long n = 0;
        if (!parse_strict_int(val, 1, MAX_PROCESS_CNT, n)) {
          err = "invalid task instances='" + val + "' (expected 1.." +
                std::to_string(MAX_PROCESS_CNT) + ")";
          return false;
        }
        cfg.instances = static_cast<int>(n);
        cfg.has_instances = true;
      } else if (key == "adapter") {
        if (!cfg.adapter.empty()) {
          err = "duplicate task key 'adapter' at line " + std::to_string(line_no);
          return false;
        }
        if (val != "live555-rtsp" && val != "none") {
          err = "unsupported adapter '" + val + "' (expected live555-rtsp or none)";
          return false;
        }
        cfg.adapter = val;
      } else {
        err = "unknown [task] key '" + key + "' at line " + std::to_string(line_no);
        return false;
      }
      continue;
    }

    instance_config &inst = parsed_instances[cur_instance];
    if (key == "protocol") {
      if (!inst.protocol.empty()) {
        err = "duplicate key 'protocol' in instance " + std::to_string(cur_instance);
        return false;
      }
      if (val != "tcp" && val != "udp") {
        err = "invalid protocol '" + val + "' in instance " + std::to_string(cur_instance);
        return false;
      }
      inst.protocol = val;
    } else if (key == "host") {
      if (!inst.host.empty()) {
        err = "duplicate key 'host' in instance " + std::to_string(cur_instance);
        return false;
      }
      if (!valid_ipv4(val)) {
        err = "invalid IPv4 host '" + val + "' in instance " + std::to_string(cur_instance);
        return false;
      }
      inst.host = val;
    } else if (key == "port") {
      if (inst.has_port) {
        err = "duplicate key 'port' in instance " + std::to_string(cur_instance);
        return false;
      }
      long p = 0;
      if (!parse_strict_int(val, 1, 65535, p)) {
        err = "invalid port '" + val + "' in instance " + std::to_string(cur_instance);
        return false;
      }
      inst.port = static_cast<uint16_t>(p);
      inst.has_port = true;
    } else if (key == "source_port") {
      if (inst.has_source_port) {
        err = "duplicate key 'source_port' in instance " + std::to_string(cur_instance);
        return false;
      }
      long p = 0;
      if (!parse_strict_int(val, 0, 65535, p) || (p != 0 && p < 1024)) {
        err = "invalid source_port '" + val + "' in instance " + std::to_string(cur_instance);
        return false;
      }
      inst.source_port = static_cast<uint16_t>(p);
      inst.has_source_port = true;
    } else if (key == "input_dir") {
      if (!inst.input_dir.empty() || val.empty()) {
        err = "invalid/duplicate 'input_dir' in instance " + std::to_string(cur_instance);
        return false;
      }
      inst.input_dir = val;
    } else if (key == "fuzzer") {
      if (!inst.fuzzer.empty() || val.empty()) {
        err = "invalid/duplicate 'fuzzer' in instance " + std::to_string(cur_instance);
        return false;
      }
      inst.fuzzer = val;
    } else if (key == "target") {
      if (!inst.target.empty() || val.empty()) {
        err = "invalid/duplicate 'target' in instance " + std::to_string(cur_instance);
        return false;
      }
      inst.target = val;
    } else if (key == "cleanup_script") {
      if (!inst.cleanup_script.empty() || val.empty()) {
        err = "invalid/duplicate 'cleanup_script' in instance " + std::to_string(cur_instance);
        return false;
      }
      inst.cleanup_script = val;
    } else if (key == "state_file") {
      if (!inst.state_file.empty() || val.empty()) {
        err = "invalid/duplicate 'state_file' in instance " + std::to_string(cur_instance);
        return false;
      }
      inst.state_file = val;
    } else if (key == "fuzzer_arg") {
      if (is_reserved_fuzzer_flag(val)) {
        err = "fuzzer_arg '" + val + "' conflicts with managed option in instance " +
              std::to_string(cur_instance);
        return false;
      }
      inst.fuzzer_args.push_back(val);
    } else if (key == "target_arg") {
      inst.target_args.push_back(val);
    } else if (key == "resource") {
      if (val.empty()) {
        err = "empty 'resource' in instance " + std::to_string(cur_instance);
        return false;
      }
      inst.resources.push_back(val);
    } else if (key == "env") {
      size_t env_eq = val.find('=');
      if (env_eq == std::string::npos || env_eq == 0) {
        err = "invalid env entry '" + val + "' in instance " + std::to_string(cur_instance);
        return false;
      }
      std::string env_key = val.substr(0, env_eq);
      std::string env_val = val.substr(env_eq + 1);
      if (env_key == CMSS_INSTANCE_ENV || env_key == CMSS_TASK_ENV ||
          env_key == CMSS_SHM_ENV || env_key == CMSS_ADAPTER_ENV) {
        err = "env key '" + env_key + "' is reserved by CMSS";
        return false;
      }
      inst.env.emplace_back(std::move(env_key), std::move(env_val));
    } else {
      err = "unknown instance key '" + key + "' in instance " + std::to_string(cur_instance);
      return false;
    }
  }

  if (!seen_task || !cfg.has_instances || cfg.adapter.empty()) {
    err = "config missing required [task] fields (instances, adapter)";
    return false;
  }
  if (static_cast<int>(parsed_instances.size()) != cfg.instances) {
    err = "instance section count mismatch: expected " + std::to_string(cfg.instances) +
          ", got " + std::to_string(parsed_instances.size());
    return false;
  }

  cfg.items.resize(cfg.instances);
  std::set<std::string> endpoints;
  std::set<uint16_t> used_source_ports;
  std::set<uint16_t> used_ports;
  std::set<fs::path> used_inputs;
  std::set<fs::path> used_state_files;
  std::vector<std::pair<int, fs::path>> all_resources;

  for (int idx = 0; idx < cfg.instances; ++idx) {
    auto it = parsed_instances.find(idx);
    if (it == parsed_instances.end() || !it->second.seen) {
      err = "missing [instance." + std::to_string(idx) + "] section";
      return false;
    }
    const instance_config &inst = it->second;
    if (inst.protocol.empty() || inst.host.empty() || !inst.has_port ||
        inst.input_dir.empty() || inst.fuzzer.empty() || inst.target.empty()) {
      err = "instance " + std::to_string(idx) + " missing required fields";
      return false;
    }
    if (inst.has_source_port && inst.source_port == inst.port) {
      err = "instance " + std::to_string(idx) + " source_port equals port";
      return false;
    }
    if (cfg.adapter == "live555-rtsp") {
      if (inst.protocol != "tcp") {
        err = "adapter live555-rtsp requires protocol=tcp in instance " + std::to_string(idx);
        return false;
      }
      if (!has_rtsp_protocol_flag(inst.fuzzer_args)) {
        err = "adapter live555-rtsp requires '-P RTSP' in fuzzer_arg for instance " +
              std::to_string(idx);
        return false;
      }
    }
    std::string ep_key = inst.protocol + ":" + inst.host + ":" + std::to_string(inst.port);
    if (!endpoints.insert(ep_key).second) {
      err = "duplicate endpoint '" + ep_key + "'";
      return false;
    }
    used_ports.insert(inst.port);
    if (inst.source_port != 0 && !used_source_ports.insert(inst.source_port).second) {
      err = "duplicate source_port " + std::to_string(inst.source_port);
      return false;
    }
    if (!check_dir_readable(inst.input_dir, err) ||
        !check_regular_executable(inst.fuzzer, "fuzzer", err) ||
        !check_regular_executable(inst.target, "target", err)) {
      return false;
    }
    if (!inst.cleanup_script.empty() &&
        !check_regular_executable(inst.cleanup_script, "cleanup_script", err)) {
      return false;
    }
    fs::path norm_input = normalize_path(inst.input_dir);
    if (!used_inputs.insert(norm_input).second) {
      err = "duplicate input_dir '" + norm_input.string() + "'";
      return false;
    }
    if (!inst.state_file.empty()) {
      fs::path norm_state = normalize_path(inst.state_file);
      if (!used_state_files.insert(norm_state).second) {
        err = "duplicate state_file '" + norm_state.string() + "'";
        return false;
      }
    }
    for (const std::string &res : inst.resources) {
      fs::path norm_res = normalize_path(res);
      for (const auto &other : all_resources) {
        if (other.first != idx && paths_overlap(norm_res, other.second)) {
          err = "resource conflict between instance " + std::to_string(other.first) + " (" +
                other.second.string() + ") and instance " + std::to_string(idx) + " (" +
                norm_res.string() + ")";
          return false;
        }
      }
      all_resources.emplace_back(idx, norm_res);
    }
    cfg.items[idx] = inst;
  }

  for (uint16_t sp : used_source_ports) {
    if (used_ports.count(sp)) {
      err = "source_port " + std::to_string(sp) + " collides with a target endpoint port";
      return false;
    }
  }
  return check_state_paths(cfg, err);
}

bool preflight_instance(const instance_config &inst, std::string &err) {
  if (!inst.state_file.empty()) {
    struct stat st{};
    if (lstat(inst.state_file.c_str(), &st) == 0 || errno != ENOENT) {
      err = "state_file already exists or cannot be inspected: '" + inst.state_file + "'";
      return false;
    }
  }
  if (!probe_endpoint(inst.protocol, inst.host, inst.port, inst.protocol == "tcp", err)) {
    return false;
  }
  if (inst.source_port != 0 &&
      !probe_endpoint(inst.protocol, inst.host, inst.source_port, false, err)) {
    return false;
  }
  return true;
}

std::string json_escape(const std::string &s) {
  std::string out = "\"";
  for (unsigned char c : s) {
    if (c == '"' || c == '\\') {
      out.push_back('\\');
      out.push_back(static_cast<char>(c));
    } else if (c == '\n') {
      out += "\\n";
    } else if (c == '\r') {
      out += "\\r";
    } else if (c == '\t') {
      out += "\\t";
    } else if (c < 0x20) {
      char buf[8];
      std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(c));
      out += buf;
    } else {
      out.push_back(static_cast<char>(c));
    }
  }
  out.push_back('"');
  return out;
}

bool write_state_file(const std::string &state_file, int slot, const run_config &cfg,
                      const instance_config &inst, const std::vector<std::string> &cmd,
                      std::string &err) {
  fs::path target_path(state_file);
  if (!target_path.parent_path().empty()) {
    std::error_code ec;
    fs::create_directories(target_path.parent_path(), ec);
    if (ec) {
      err = "cannot create state_file parent directory: " + ec.message();
      return false;
    }
  }
  std::string tmp_path = state_file + ".tmp." + std::to_string(static_cast<long>(getpid()));
  int fd = open(tmp_path.c_str(), O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0644);
  if (fd < 0) {
    err = "cannot create temp state file '" + tmp_path + "': " + std::strerror(errno);
    return false;
  }
  std::string body = "{\n";
  body += "  \"slot\": " + std::to_string(slot) + ",\n";
  body += "  \"pid\": " + std::to_string(static_cast<long>(getpid())) + ",\n";
  body += "  \"protocol\": " + json_escape(inst.protocol) + ",\n";
  body += "  \"host\": " + json_escape(inst.host) + ",\n";
  body += "  \"port\": " + std::to_string(inst.port) + ",\n";
  body += "  \"source_port\": " + std::to_string(inst.source_port) + ",\n";
  body += "  \"adapter\": " + json_escape(cfg.adapter) + ",\n";
  body += "  \"input_dir\": " + json_escape(inst.input_dir) + ",\n";
  body += "  \"command\": [";
  for (size_t i = 0; i < cmd.size(); ++i) {
    if (i > 0) body += ", ";
    body += json_escape(cmd[i]);
  }
  body += "]\n}\n";

  size_t written = 0;
  while (written < body.size()) {
    ssize_t n = write(fd, body.data() + written, body.size() - written);
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) {
      int saved = errno;
      close(fd);
      unlink(tmp_path.c_str());
      err = std::string("write state file failed: ") + std::strerror(saved);
      return false;
    }
    written += static_cast<size_t>(n);
  }
  if (close(fd) != 0) {
    int saved = errno;
    unlink(tmp_path.c_str());
    err = std::string("close state file failed: ") + std::strerror(saved);
    return false;
  }
  // Same-directory hard-link publication is atomic and fails if any target
  // already exists, including one created after preflight.
  if (link(tmp_path.c_str(), state_file.c_str()) != 0) {
    int saved = errno;
    unlink(tmp_path.c_str());
    err = std::string("publish state file without replacement failed: ") + std::strerror(saved);
    return false;
  }
  if (unlink(tmp_path.c_str()) != 0) {
    err = std::string("remove own state temporary failed: ") + std::strerror(errno);
    return false;
  }
  return true;
}

}  // namespace

int main(int argc, char **argv) {
  bool validate_only = false;
  std::string config_path;
  if (argc == 3 && std::strcmp(argv[1], "--validate") == 0) {
    validate_only = true;
    config_path = argv[2];
  } else if (argc == 2 && std::strcmp(argv[1], "--validate") != 0) {
    config_path = argv[1];
  } else {
    std::fprintf(stderr, "Usage: cmss-launch [--validate] <config>\n");
    return 1;
  }

  run_config cfg;
  std::string err;
  if (!parse_and_validate_config(config_path, cfg, err)) {
    std::fprintf(stderr, "cmss-launch: config error: %s\n", err.c_str());
    return 1;
  }

  if (validate_only) {
    for (int idx = 0; idx < cfg.instances; ++idx) {
      if (!preflight_instance(cfg.items[idx], err)) {
        std::fprintf(stderr, "cmss-launch: preflight failed for instance %d: %s\n", idx, err.c_str());
        return 1;
      }
    }
    return 0;
  }

  const char *slot_env = std::getenv(CMSS_INSTANCE_ENV);
  long slot_long = -1;
  if (!slot_env || !parse_strict_int(slot_env, 0, cfg.instances - 1, slot_long)) {
    std::fprintf(stderr, "cmss-launch: missing or invalid %s='%s' (expected 0..%d)\n",
                 CMSS_INSTANCE_ENV, slot_env ? slot_env : "", cfg.instances - 1);
    return 1;
  }
  int slot = static_cast<int>(slot_long);
  const instance_config &inst = cfg.items[slot];

  if (!preflight_instance(inst, err)) {
    std::fprintf(stderr, "cmss-launch: instance %d preflight failed: %s\n", slot, err.c_str());
    return 1;
  }

  if (setenv(CMSS_ADAPTER_ENV, cfg.adapter.c_str(), 1) != 0 ||
      setenv("CMSS_INSTANCE_HOST", inst.host.c_str(), 1) != 0 ||
      setenv("CMSS_INSTANCE_PORT", std::to_string(inst.port).c_str(), 1) != 0 ||
      setenv("CMSS_INSTANCE_PROTOCOL", inst.protocol.c_str(), 1) != 0) {
    std::fprintf(stderr, "cmss-launch: setenv failed: %s\n", std::strerror(errno));
    return 1;
  }
  for (const auto &kv : inst.env) {
    if (setenv(kv.first.c_str(), kv.second.c_str(), 1) != 0) {
      std::fprintf(stderr, "cmss-launch: setenv(%s) failed: %s\n",
                   kv.first.c_str(), std::strerror(errno));
      return 1;
    }
  }

  std::vector<std::string> cmd;
  cmd.push_back(inst.fuzzer);
  cmd.push_back("-i");
  cmd.push_back(inst.input_dir);
  cmd.push_back("-N");
  cmd.push_back(inst.protocol + "://" + inst.host + "/" + std::to_string(inst.port));
  if (inst.source_port != 0) {
    cmd.push_back("-l");
    cmd.push_back(std::to_string(inst.source_port));
  }
  if (!inst.cleanup_script.empty()) {
    cmd.push_back("-c");
    cmd.push_back(inst.cleanup_script);
  }
  for (const std::string &arg : inst.fuzzer_args) cmd.push_back(arg);
  cmd.push_back(inst.target);
  for (const std::string &arg : inst.target_args) cmd.push_back(arg);

  if (!inst.state_file.empty() && !write_state_file(inst.state_file, slot, cfg, inst, cmd, err)) {
    std::fprintf(stderr, "cmss-launch: %s\n", err.c_str());
    return 1;
  }

  std::vector<char *> exec_argv;
  exec_argv.reserve(cmd.size() + 1);
  for (std::string &arg : cmd) exec_argv.push_back(arg.data());
  exec_argv.push_back(nullptr);

  execv(exec_argv[0], exec_argv.data());
  std::fprintf(stderr, "cmss-launch: execv(%s) failed: %s\n", exec_argv[0], std::strerror(errno));
  return 127;
}
