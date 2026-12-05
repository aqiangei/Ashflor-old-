#include <Server/FeedbackStore.hh>
#include <Server/FeedbackSha256.hh>
#include <Server/NodeFs.hh>
#include <Helpers/UTF8.hh>
#include <Shared/Binary.hh>
#include <Shared/ClientAddress.hh>

#include <algorithm>
#include <vector>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <deque>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <limits>
#include <optional>
#include <random>
#include <sstream>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#ifndef WASM_SERVER
#include <filesystem>
#include <fcntl.h>
#include <unistd.h>
#include <zlib.h>
#endif

namespace {
struct Entry {
    uint32_t id;
    uint64_t timestamp;
    std::string author, text;
    uint64_t source = 0;
    uint8_t handled = 0;  // ops marked as processed
    uint8_t resolved = 0; // author marked issue as fixed
    std::string reply;
    uint64_t reply_timestamp = 0;
    struct Supplement { uint64_t timestamp; std::string text; };
    std::vector<Supplement> supplements;
    std::string browser_owner;
    std::string thread_token;
    bool from_aqa = false;
};
constexpr char const *kModKey = "aqa";
std::deque<Entry> entries;
std::deque<Entry> private_entries;
std::string private_key;
std::string operator_key;
bool operator_configured = false;
std::unordered_map<uint64_t, std::deque<uint64_t>> operator_attempts;
std::deque<uint64_t> operator_global_attempts;
std::unordered_map<std::string, uint64_t> operator_sessions;
constexpr char operator_session_file[] = "feedback-operator.sessions";
bool private_writable = false;
constexpr char private_file[] = "feedback-private.chat.dat";
constexpr char private_backup[] = "feedback-private.chat.dat.bak";
constexpr size_t thread_id_size = 32, thread_token_size = 96;
std::unordered_map<std::string, uint64_t> attempts;
std::deque<uint64_t> global_attempts;
std::string last_saved;
uint64_t salt = 0, last_snapshot_hour = UINT64_MAX;
uint32_t next_id = 1;
bool writable = true;
constexpr char file[] = "feedback.dat";
constexpr char backup[] = "feedback.dat.bak";
constexpr char salt_file[] = "feedback-salt.dat";
constexpr size_t max_private_entries = 5000, max_supplements = 12;
constexpr uint64_t minute = 60000, day = 24 * 60 * minute;
// Same wire value space as FeedbackResultCode; appended after kFeedbackNotFound.
constexpr uint8_t kFeedbackBanned = 10;
constexpr uint8_t kFeedbackDailyQuota = 11;
constexpr uint64_t post_interval = 10000;
constexpr char bans_file[] = "feedback-bans.dat";
struct Ban { uint64_t timestamp = 0; uint32_t post = 0; std::string note; };
// Keyed by the salted source hash, so the ban list never holds an address either.
std::unordered_map<uint64_t, Ban> bans;
#ifdef ASHFLOR_FEEDBACK_TEST
uint64_t test_time = 1792800000000ull;
#endif

uint64_t now_ms() {
#ifdef ASHFLOR_FEEDBACK_TEST
    return test_time;
#else
    return (uint64_t)std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
#endif
}
std::string read_file(char const *path) {
#ifdef WASM_SERVER
    char *ptr = node_fs_read_alloc(path);
    if (!ptr) return {};
    std::string result(ptr); std::free(ptr); return result;
#else
    std::ifstream in(path, std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(in), {});
#endif
}
bool write_atomic(char const *path, std::string const &data) {
#ifdef WASM_SERVER
    return node_fs_write_durable_atomic(path, data.data(), (int)data.size()) != 0;
#else
    std::string temp = std::string(path) + ".tmp";
    int fd = ::open(temp.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) return false;
    size_t at = 0;
    while (at < data.size()) {
        auto n = ::write(fd, data.data() + at, data.size() - at);
        if (n <= 0) { ::close(fd); return false; }
        at += (size_t)n;
    }
    bool ok = ::fsync(fd) == 0;
    ok &= ::close(fd) == 0;
    if (!ok || std::rename(temp.c_str(), path) != 0) return false;
    int dir = ::open(".", O_RDONLY | O_DIRECTORY);
    if (dir >= 0) { ::fsync(dir); ::close(dir); }
    return true;
#endif
}

constexpr size_t board_compression_threshold = 8 * 1024 * 1024;
constexpr size_t snapshot_compression_threshold = 1024 * 1024;

// Native zlib reads both the legacy text file and its gzip representation.
// Keep an unreadable file distinct from an empty or absent store.
std::optional<std::string> read_board_file(char const *path) {
#ifdef WASM_SERVER
    return read_file(path);
#else
    std::error_code ec;
    if (!std::filesystem::exists(path, ec)) {
        if (ec) return std::nullopt;
        return std::string{};
    }
    gzFile in = gzopen(path, "rb");
    if (!in) return std::nullopt;
    std::string decoded;
    char buffer[64 * 1024];
    int count;
    while ((count = gzread(in, buffer, sizeof buffer)) > 0)
        decoded.append(buffer, static_cast<size_t>(count));
    int error = Z_OK;
    gzerror(in, &error);
    const int close_error = gzclose(in);
    if (count < 0 || (error != Z_OK && error != Z_STREAM_END) || close_error != Z_OK)
        return std::nullopt;
    return decoded;
#endif
}

#ifndef WASM_SERVER
std::optional<std::string> compress_board_file(std::string const &data) {
    if (data.size() > std::numeric_limits<uInt>::max()) return std::nullopt;
    z_stream stream{};
    if (deflateInit2(&stream, Z_BEST_SPEED, Z_DEFLATED, MAX_WBITS + 16, 8, Z_DEFAULT_STRATEGY) != Z_OK)
        return std::nullopt;
    const uLong bound = deflateBound(&stream, static_cast<uLong>(data.size()));
    if (bound > std::numeric_limits<uInt>::max()) {
        deflateEnd(&stream);
        return std::nullopt;
    }
    std::string compressed(bound, '\0');
    // zlib declares this pointer mutable without ZLIB_CONST; deflate only reads it.
    stream.next_in = reinterpret_cast<Bytef *>(const_cast<char *>(data.data()));
    stream.avail_in = static_cast<uInt>(data.size());
    stream.next_out = reinterpret_cast<Bytef *>(compressed.data());
    stream.avail_out = static_cast<uInt>(bound);
    const int result = deflate(&stream, Z_FINISH);
    const auto written = stream.total_out;
    deflateEnd(&stream);
    if (result != Z_STREAM_END || written >= data.size()) return std::nullopt;
    compressed.resize(written);
    return compressed;
}
#endif

bool write_board_file(char const *path, std::string const &data,
                      size_t threshold = board_compression_threshold) {
#ifdef WASM_SERVER
    (void)threshold;
#else
    if (data.size() >= threshold) {
        if (const auto compressed = compress_board_file(data)) return write_atomic(path, *compressed);
    }
#endif
    return write_atomic(path, data);
}

std::string canonical(std::string const &text) {
    if (text.empty() || text.size() > 960 || !UTF8Parser::is_valid_utf8(text)) return {};
    UTF8Parser parser(text);
    uint32_t count = 0, lines = 0;
    std::string result;
    bool space = false;
    size_t offset = 0;
    while (!parser.at_end()) {
        uint32_t width = parser.next_symbol_len(), c = parser.next_symbol();
        if ((width == 2 && c < 0x80) || (width == 3 && c < 0x800)
            || (width == 4 && (c < 0x10000 || c > 0x10ffff))
            || (c >= 0xd800 && c <= 0xdfff) || ++count > 240
            || (c < 0x20 && c != '\n' && c != '\t') || c == 0x7f
            || (c >= 0x200b && c <= 0x200f) || (c >= 0x202a && c <= 0x202e)
            || (c >= 0x2060 && c <= 0x206f) || c == 0xfeff) return {};
        if (c == '\n' && ++lines > 8) return {};
        bool whitespace = c <= 0x20 || c == 0xa0 || c == 0x3000 || (c >= 0x2000 && c <= 0x200a);
        if (whitespace) space = !result.empty();
        else {
            if (space) result += ' ';
            space = false;
            if (c >= 'A' && c <= 'Z') result += (char)(c + 'a' - 'A');
            else result.append(text, offset, width);
        }
        offset += width;
    }
    return result;
}
std::string account_key(std::string name) {
    for (char &c : name) if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
    return name;
}
uint64_t source_key(std::string const &source) {
    uint64_t value = 14695981039346656037ull ^ salt;
    for (unsigned char c : ClientAddress::quota_key(source)) value = (value ^ c) * 1099511628211ull;
    return value ? value : 1;
}
bool valid_hex(std::string_view value, size_t length) {
    return value.size() == length &&
        value.find_first_not_of("0123456789abcdef") == std::string_view::npos;
}
std::string_view thread_id(std::string_view token) { return token.substr(0, thread_id_size); }

bool parse_line(std::string const &line, Entry &e, uint32_t previous, bool allow_chat) {
    if (line.empty() || line == "\r") return false;
    std::istringstream in(line);
    e = {};
    if (!(in >> e.id >> e.timestamp >> std::quoted(e.author) >> std::quoted(e.text))
        || e.id <= previous || e.author.empty() || e.text.empty() || e.text.size() > 960
        || !UTF8Parser::is_valid_utf8(e.text) || !UTF8Parser::is_valid_utf8(e.author))
        return false;
    // Reject timestamps that become Invalid Date in JS (breaks feedback.html render).
    if (e.timestamp > 1ull << 53) return false;
    std::string tag;
    while (in >> tag) {
        if (tag.starts_with("ip:")) {
            try {
                size_t n;
                e.source = std::stoull(tag.substr(3), &n);
                if (n != tag.size() - 3) return false;
            } catch (...) { return false; }
        } else if (tag.starts_with("done:")) {
            std::string v = tag.substr(5);
            if (v != "0" && v != "1") return false;
            e.handled = (uint8_t) (v[0] - '0');
        } else if (tag.starts_with("fix:")) {
            // "fix:" is 4 chars — substr(5) made every row with fix:0/1 unreadable.
            std::string v = tag.substr(4);
            if (v != "0" && v != "1") return false;
            e.resolved = (uint8_t) (v[0] - '0');
        } else if (tag == "reply:") {
            if (!e.reply.empty() || !(in >> std::quoted(e.reply)) || canonical(e.reply).empty())
                return false;
        } else if (tag.starts_with("reply_at:")) {
            if (e.reply.empty() || e.reply_timestamp != 0) return false;
            const std::string value = tag.substr(9);
            if (value.empty() || value.find_first_not_of("0123456789") != std::string::npos)
                return false;
            try {
                e.reply_timestamp = std::stoull(value);
            } catch (...) { return false; }
            if (!e.reply_timestamp || e.reply_timestamp > 8640000000000000ull) return false;
        } else if (!allow_chat && tag.starts_with("browser_owner:")) {
            if (!e.browser_owner.empty() || !valid_hex(std::string_view(tag).substr(14), 64))
                return false;
            e.browser_owner = tag.substr(14);
        } else if (!allow_chat && tag == "supplement:") {
            Entry::Supplement extra{};
            if (e.supplements.size() >= max_supplements ||
                !(in >> extra.timestamp >> std::quoted(extra.text)) ||
                !extra.timestamp || extra.timestamp > 8640000000000000ull ||
                canonical(extra.text).empty()) return false;
            e.supplements.push_back(std::move(extra));
        } else if (allow_chat && tag.starts_with("chat:")) {
            if (!e.thread_token.empty() || !valid_hex(std::string_view(tag).substr(5), thread_token_size))
                return false;
            e.thread_token = tag.substr(5);
        } else if (allow_chat && tag == "aqa:1" && !e.thread_token.empty() && !e.from_aqa) {
            e.from_aqa = true;
        } else {
            return false;
        }
    }
    return true;
}
bool quoted_record_open(std::string const &text) {
    bool quoted = false, escaped = false;
    for (char c : text) {
        if (escaped) { escaped = false; continue; }
        if (quoted && c == '\\') { escaped = true; continue; }
        if (c == '"') quoted = !quoted;
    }
    return quoted;
}
// std::quoted preserves literal newlines in text. Read a bounded logical record
// before judging it corrupt, while keeping later rows recoverable on failure.
bool parse(std::string const &raw, std::deque<Entry> &out, bool private_chat = false) {
    out.clear();
    if (raw.empty()) return true;
    uint32_t previous = 0;
    size_t bad = 0;
    std::istringstream in(raw);
    std::string line;
    while (std::getline(in, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty()) continue;
        Entry e{};
        bool valid = parse_line(line, e, previous, private_chat);
        if (!valid && quoted_record_open(line)) {
            auto const next_line = in.tellg();
            std::string record = line, continuation;
            constexpr size_t maxRecordBytes = 4096 + max_supplements * 2000;
            while (record.size() <= maxRecordBytes && std::getline(in, continuation)) {
                if (!continuation.empty() && continuation.back() == '\r') continuation.pop_back();
                if (record.size() + 1 + continuation.size() > maxRecordBytes) break;
                record += '\n';
                record += continuation;
                if (!quoted_record_open(record)) {
                    valid = parse_line(record, e, previous, private_chat);
                    break;
                }
            }
            if (!valid && next_line != std::streampos(-1)) {
                in.clear();
                in.seekg(next_line); // Skip only the corrupt first line.
            }
        }
        if (!valid) {
            ++bad;
            continue;
        }
        previous = e.id;
        out.push_back(std::move(e));
        if (private_chat && out.size() > max_private_entries) out.pop_front();
    }
    if (bad) std::cerr << "[feedback] skipped " << bad << " corrupt line(s), kept " << out.size() << '\n';
    // Empty file is ok; totally unreadable non-empty file is not.
    return bad == 0 || (!private_chat && (!out.empty() ||
        raw.find_first_not_of(" \t\r\n") == std::string::npos));
}
std::string serialize(std::deque<Entry> const &rows = entries) {
    std::ostringstream out;
    for (auto const &e : rows) {
        out << e.id << ' ' << e.timestamp << ' ' << std::quoted(e.author)
            << ' ' << std::quoted(e.text) << " ip:" << e.source
            << " done:" << (unsigned) e.handled
            << " fix:" << (unsigned) e.resolved;
        if (!e.reply.empty()) out << " reply: " << std::quoted(e.reply);
        if (e.reply_timestamp) out << " reply_at:" << e.reply_timestamp;
        if (!e.browser_owner.empty()) out << " browser_owner:" << e.browser_owner;
        for (auto const &extra : e.supplements)
            out << " supplement: " << extra.timestamp << ' ' << std::quoted(extra.text);
        if (!e.thread_token.empty()) out << " chat:" << e.thread_token;
        if (e.from_aqa) out << " aqa:1";
        out << '\n';
    }
    return out.str();
}
void snapshot(uint64_t now) {
    uint64_t hour = now / (60 * minute);
    if (last_snapshot_hour == hour || last_saved.empty()) return;
#ifdef WASM_SERVER
    node_fs_snapshot(file);
#else
    try {
        std::filesystem::create_directories("backups");
        auto path = "backups/feedback-" + std::to_string(hour) + ".dat";
        if (!write_board_file(path.c_str(), last_saved, snapshot_compression_threshold)) throw 0;
        std::vector<std::filesystem::path> files;
        for (auto const &entry : std::filesystem::directory_iterator("backups")) {
            auto name = entry.path().filename().string();
            if (entry.is_regular_file() && name.starts_with("feedback-") && name.ends_with(".dat")
                && name.substr(9, name.size() - 13).find_first_not_of("0123456789") == std::string::npos)
                files.push_back(entry.path());
        }
        std::sort(files.begin(), files.end());
        while (files.size() > 40) { std::filesystem::remove(files.front()); files.erase(files.begin()); }
    } catch (...) { std::cerr << "[feedback] snapshot failed; primary and recovery copy retained\n"; return; }
#endif
    last_snapshot_hour = hour;
}
std::string json_string(std::string const &s) {
    std::string out = "\"";
    for (unsigned char c : s) {
        if (c == '"' || c == '\\') { out += '\\'; out += (char)c; }
        else if (c < 0x20) { char buf[8]; std::snprintf(buf, sizeof(buf), "\\u%04x", c); out += buf; }
        else out += (char)c;
    }
    return out + '"';
}

void load_private() {
    private_entries.clear();
    private_writable = false;
    private_key = operator_configured ? operator_key : read_file("feedback-private.key");
    while (!private_key.empty() && (private_key.back() == '\n' || private_key.back() == '\r'))
        private_key.pop_back();
    if ((!operator_configured && private_key.size() != 64) || private_key.empty() ||
        private_key.find_first_not_of("0123456789abcdef") != std::string::npos) {
        private_key.clear();
        return;
    }
    std::string primary = read_file(private_file);
    std::string recovery = read_file(private_backup);
    // Keep the old inbox intact for rollback; import its rows only before the
    // first chat save, since they have no browser token to attach to a thread.
    if (primary.empty() && recovery.empty()) {
        primary = read_file("feedback-private.dat");
        recovery = read_file("feedback-private.dat.bak");
    }
    std::deque<Entry> loaded;
    if (!primary.empty() && parse(primary, loaded, true)) {
        private_entries = std::move(loaded);
        private_writable = true;
    } else if (!recovery.empty() && parse(recovery, loaded, true)) {
        private_entries = std::move(loaded);
        private_writable = write_atomic(private_file, recovery);
    } else if (primary.empty() && recovery.empty()) {
        private_writable = true;
    }
}

bool secret_matches(std::string const &key, std::string_view expected) {
    if (expected.empty() || key.size() != expected.size()) return false;
    unsigned difference = 0;
    for (size_t i = 0; i < key.size(); ++i)
        difference |= (unsigned char)key[i] ^ (unsigned char)expected[i];
    return difference == 0;
}

bool moderator_key_matches(std::string const &key) {
    return secret_matches(key, operator_configured ? std::string_view(operator_key) : kModKey);
}

bool save_operator_sessions() {
    std::ostringstream out;
    for (auto const &[token, expires] : operator_sessions) out << token << ' ' << expires << '\n';
    return write_atomic(operator_session_file, out.str());
}

// A post's owner credential and its private chat credential have separate scopes.
std::string browser_chat_token(std::string const &owner) {
    if (!valid_hex(owner, 64)) return {};
    return flix::crypto::sha256Hex("feedback-browser-chat-id:" + owner).substr(0, thread_id_size)
        + flix::crypto::sha256Hex("feedback-browser-chat-secret:" + owner);
}

const Entry *public_post(uint32_t id) {
    const auto found = std::find_if(entries.begin(), entries.end(),
        [id](auto const &entry) { return entry.id == id; });
    return found == entries.end() ? nullptr : &*found;
}

const Entry* latest_in_thread(std::string_view id) {
    for (auto i = private_entries.rbegin(); i != private_entries.rend(); ++i)
        if (thread_id(i->thread_token) == id) return &*i;
    return nullptr;
}

std::string private_message_json(Entry const &entry, std::string const &author) {
    return "{\"id\":" + std::to_string(entry.id) + ",\"timestamp\":" +
        std::to_string(entry.timestamp) + ",\"author\":" + json_string(author) +
        ",\"text\":" + json_string(entry.text) + ",\"fromAqa\":" +
        (entry.from_aqa ? "true" : "false") + ",\"thread\":" +
        json_string(std::string(thread_id(entry.thread_token))) + '}';
}

std::string append_private(Entry entry) {
    if (!private_entries.empty() && private_entries.back().id == UINT32_MAX)
        return "{\"ok\":false,\"msg\":\"私信暂不可用\"}";
    entry.id = private_entries.empty() ? 1 : private_entries.back().id + 1;
    const std::string previous = serialize(private_entries);
    private_entries.push_back(std::move(entry));
    const bool full = private_entries.size() > max_private_entries;
    Entry oldest;
    if (full) { oldest = std::move(private_entries.front()); private_entries.pop_front(); }
    if ((!previous.empty() && !write_atomic(private_backup, previous)) ||
        !write_atomic(private_file, serialize(private_entries))) {
        private_entries.pop_back();
        if (full) private_entries.push_front(std::move(oldest));
        return "{\"ok\":false,\"msg\":\"私信保存失败，请稍后再试\"}";
    }
    const Entry &saved = private_entries.back();
    return "{\"ok\":true,\"timestamp\":" + std::to_string(saved.timestamp) +
        ",\"message\":" + private_message_json(saved, saved.from_aqa ? "aqa" : saved.author) + '}';
}
}

namespace {
bool banned(uint64_t network) { return network != 0 && bans.count(network) != 0; }

std::string clip_note(std::string text) {
    for (char &c : text) if (c == '\n' || c == '\r' || c == '\t') c = ' ';
    if (text.size() <= 150) return text;
    size_t end = 150;
    while (end > 0 && (static_cast<unsigned char>(text[end]) & 0xC0) == 0x80) --end;
    return text.substr(0, end);
}

void load_bans() {
    bans.clear();
    std::istringstream in(read_file(bans_file));
    std::string line;
    while (std::getline(in, line)) {
        std::istringstream row(line);
        uint64_t network = 0;
        Ban ban;
        if (row >> network >> ban.timestamp >> ban.post >> std::quoted(ban.note) && network)
            bans[network] = std::move(ban);
    }
}

bool save_bans() {
    std::ostringstream out;
    for (auto const &[network, ban] : bans)
        out << network << ' ' << ban.timestamp << ' ' << ban.post << ' ' << std::quoted(ban.note) << '\n';
    return write_atomic(bans_file, out.str());
}
}

void FeedbackStore::load() {
    operator_attempts.clear();
    operator_global_attempts.clear();
    operator_key = read_file("feedback-operator.key");
    operator_configured = !operator_key.empty();
    while (!operator_key.empty() && (operator_key.back() == '\n' || operator_key.back() == '\r'))
        operator_key.pop_back();
    if (operator_key.size() < 10 || operator_key.size() > 128 ||
        operator_key.find_first_not_of("0123456789abcdef") != std::string::npos)
        operator_key.clear();
    operator_sessions.clear();
    if (!operator_key.empty()) {
        std::istringstream saved(read_file(operator_session_file));
        std::string token;
        uint64_t expires;
        const uint64_t now = now_ms();
        while (operator_sessions.size() < 64 && saved >> token >> expires) {
            if (valid_hex(token, 64) && expires > now && expires - now <= 30 * day)
                operator_sessions.emplace(std::move(token), expires);
        }
    }
    load_private();
    load_bans();
    entries.clear(); attempts.clear(); global_attempts.clear(); next_id = 1;
    last_saved.clear(); writable = true; last_snapshot_hour = UINT64_MAX;
    const auto primary = read_board_file(file);
    const auto recovery = read_board_file(backup);
    std::deque<Entry> loaded;
    if (primary && ((!primary->empty() && parse(*primary, loaded)) ||
                    (primary->empty() && recovery && recovery->empty()))) {
        last_saved = *primary; entries = std::move(loaded);
    } else {
        loaded.clear();
        if (recovery && !recovery->empty() && parse(*recovery, loaded)) {
            entries = std::move(loaded); last_saved = *recovery;
            writable = write_board_file(file, *recovery);
            std::cerr << "[feedback] recovered from backup\n";
        } else {
            writable = false;
            std::cerr << "[feedback] both data copies invalid; refusing to overwrite\n";
        }
    }
    for (auto const &e : entries) next_id = e.id == UINT32_MAX ? 0 : e.id + 1;
    salt = 0;
    std::istringstream(read_file(salt_file)) >> salt;
    if (!salt) {
        for (auto const &e : entries) if (e.source != 0) {
            writable = false;
            std::cerr << "[feedback] missing quota salt; restore feedback-salt.dat before posting\n";
            return;
        }
        // Private, persistent salt; IP addresses never appear in the public board or data records.
        std::random_device random;
        salt = ((uint64_t)random() << 32) ^ random() ^ now_ms();
        if (!salt) salt = 1;
        writable &= write_atomic(salt_file, std::to_string(salt));
    }
    if (!last_saved.empty()) {
        writable &= write_board_file(backup, last_saved);
        snapshot(now_ms());
    }
}

uint8_t FeedbackStore::post(std::string const &author, std::string const &text, uint32_t &id,
                            std::string const &source, std::string const &browserOwner) {
    id = 0;
    if (!browserOwner.empty() && !valid_hex(browserOwner, 64)) return kFeedbackInvalid;
    if (author.empty()) return kFeedbackNeedAccount;
    if (!writable || next_id == 0) return kFeedbackStorageError;
    if (banned(source_key(source))) return kFeedbackBanned;
    uint64_t now = now_ms();
    while (!global_attempts.empty() && now >= global_attempts.front() && now - global_attempts.front() >= 1000)
        global_attempts.pop_front();
    if (global_attempts.size() >= 200) return kFeedbackBusy;
    global_attempts.push_back(now);
    if (attempts.size() > 8192) {
        for (auto it = attempts.begin(); it != attempts.end();)
            if (now >= it->second && now - it->second > 10 * minute) it = attempts.erase(it); else ++it;
        if (attempts.size() > 8192) return kFeedbackBusy;
    }
    std::string account = account_key(author), ip = "ip:" + std::to_string(source_key(source));
    for (auto const &key : { "user:" + account, ip }) {
        auto found = attempts.find(key);
        if (found != attempts.end() && (now < found->second || now - found->second < post_interval)) return kFeedbackTooFast;
    }
    attempts["user:" + account] = attempts[ip] = now;
    std::string normalized = canonical(text);
    if (normalized.empty()) return kFeedbackInvalid;
    uint64_t network = source_key(source);
    // The page promises daily limits that reset at midnight Beijing time (UTC+8).
    const uint64_t today_start = (now + 8 * 60 * minute) / day * day - 8 * 60 * minute;
    uint32_t user10 = 0, user_today = 0, ip10 = 0, ip_today = 0, all1 = 0, all60 = 0, all24 = 0, duplicates = 0;
    for (auto it = entries.rbegin(); it != entries.rend(); ++it) {
        uint64_t age = now >= it->timestamp ? now - it->timestamp : 0;

        if (age >= day) continue;
        bool same_user = account_key(it->author) == account, same_ip = it->source != 0 && it->source == network;
        ++all24;
        if (age < minute) ++all1;
        if (age < 60 * minute) ++all60;
        const bool today = it->timestamp >= today_start;
        if (same_user) { if (today) ++user_today; if (age < 10 * minute) ++user10; }
        if (same_ip) { if (today) ++ip_today; if (age < 10 * minute) ++ip10; }
        if (canonical(it->text) == normalized) {
            if (same_user || same_ip) return kFeedbackDuplicate;
            ++duplicates;
        }
    }
    if (duplicates >= 5) return kFeedbackDuplicate;
    if (user_today >= 50 || ip_today >= 100) return kFeedbackDailyQuota;
    if (user10 >= 10 || ip10 >= 12) return kFeedbackQuota;
    if (all1 >= 200 || all60 >= 3000 || all24 >= 20000) return kFeedbackBusy;
    entries.push_back({next_id, now, author, text, network});
    entries.back().browser_owner = browserOwner;
    std::string data = serialize();
    if (!write_board_file(backup, last_saved.empty() ? data : last_saved) || !write_board_file(file, data)) {
        entries.pop_back();
        return kFeedbackStorageError;
    }
    last_saved = std::move(data);
    id = next_id++;
    snapshot(now);
    return kFeedbackPosted;
}

static void append_public_entry(std::string &out, Entry const &entry) {
    out += "{\"id\":" + std::to_string(entry.id) + ",\"timestamp\":" + std::to_string(entry.timestamp)
        + ",\"author\":" + json_string(entry.author) + ",\"text\":" + json_string(entry.text)
        + ",\"handled\":" + (entry.handled ? "1" : "0")
        + ",\"resolved\":" + (entry.resolved ? "1" : "0")
        + ",\"reply\":" + json_string(entry.reply)
        + ",\"replyTimestamp\":" + std::to_string(entry.reply_timestamp);
    out += ",\"supplements\":[";
    bool first = true;
    for (auto const &extra : entry.supplements) {
        if (!first) out += ',';
        first = false;
        out += "{\"timestamp\":" + std::to_string(extra.timestamp) +
               ",\"text\":" + json_string(extra.text) + '}';
    }
    out += "]}";
}

std::string FeedbackStore::page_json(uint32_t before, uint32_t archive_page,
                                     uint32_t archive_size, uint32_t anchor) {
    auto cursor = entries.cend();
    uint32_t total = 0;
    if (archive_size) {
        archive_size = std::min(archive_size, 30u);
        if (!anchor && !entries.empty()) anchor = entries.back().id;
        cursor = std::upper_bound(entries.cbegin(), entries.cend(), anchor,
                                  [](uint32_t id, const auto& entry) { return id < entry.id; });
        total = static_cast<uint32_t>(cursor - entries.cbegin());
        const uint32_t last_page = total ? (total - 1) / archive_size : 0;
        archive_page = std::min(archive_page, last_page);
        cursor -= archive_page * archive_size;
    }
    // Always serve the in-memory board for reads. Posts still require writable.
    std::string out = "{\"ok\":true,\"entries\":[";
    uint32_t n = 0, last = 0; bool more = false;
    for (auto i = std::make_reverse_iterator(cursor); i != entries.crend(); ++i) {
        if (!archive_size && before && i->id >= before) continue;
        if (n == (archive_size ? archive_size : 30u)) { more = true; break; }
        if (n++) out += ',';
        append_public_entry(out, *i);
        last = i->id;
    }
    out += "],\"next_before\":" + std::to_string(more ? last : 0);
    if (archive_size) {
        out += ",\"archiveTotal\":" + std::to_string(total)
            + ",\"archivePage\":" + std::to_string(archive_page)
            + ",\"archiveAnchor\":" + std::to_string(anchor);
    }
    return out + '}';
}

std::string FeedbackStore::mine_page_json(std::string const &owner, uint32_t page,
                                            uint32_t size, uint32_t anchor, bool replied_only) {
    if (!valid_hex(owner, 64)) return "{\"ok\":false}";
    size = std::clamp(size, 1u, 30u);
    if (!anchor && !entries.empty()) anchor = entries.back().id;
    std::vector<Entry const*> matches;
    for (auto i = entries.crbegin(); i != entries.crend(); ++i) {
        if (i->id <= anchor && (!replied_only || !i->reply.empty()) &&
            !i->browser_owner.empty() && secret_matches(owner, i->browser_owner)) {
            matches.push_back(&*i);
        }
    }
    const uint32_t count = static_cast<uint32_t>(matches.size());
    page = std::min(page, count ? (count - 1) / size : 0);
    const uint32_t begin = page * size;
    const uint32_t end = std::min(count, begin + size);
    std::string out = "{\"ok\":true,\"entries\":[";
    for (uint32_t i = begin; i < end; ++i) {
        if (i != begin) out += ',';
        append_public_entry(out, *matches[i]);
    }
    out += "],\"archiveTotal\":" + std::to_string(count)
        + ",\"archivePage\":" + std::to_string(page)
        + ",\"archiveAnchor\":" + std::to_string(anchor) + '}';
    return out;
}

std::string FeedbackStore::auth_json(std::string const &key) {
    if (!moderator_key_matches(key))
        return "{\"ok\":false,\"msg\":\"密钥错误\"}";
    return "{\"ok\":true,\"msg\":\"已验证\"}";
}

bool FeedbackStore::operator_attempt_allowed(std::string const &source) {
    if (!operator_configured) return true;
    const uint64_t now = now_ms();
    const auto expired = [now](uint64_t at) { return now >= at && now - at >= minute; };
    while (!operator_global_attempts.empty() && expired(operator_global_attempts.front()))
        operator_global_attempts.pop_front();
    if (operator_global_attempts.size() >= 120) return false;
    if (operator_attempts.size() >= 4096) {
        for (auto it = operator_attempts.begin(); it != operator_attempts.end();) {
            if (expired(it->second.back())) it = operator_attempts.erase(it);
            else ++it;
        }
        if (operator_attempts.size() >= 4096) return false;
    }
    auto &recent = operator_attempts[source_key(source)];
    while (!recent.empty() && expired(recent.front())) recent.pop_front();
    if (recent.size() >= 15) return false;
    recent.push_back(now);
    operator_global_attempts.push_back(now);
    return true;
}

std::string FeedbackStore::create_operator_session(std::string const &key) {
    if (operator_key.empty() || !secret_matches(key, operator_key)) return {};
    const uint64_t now = now_ms();
    for (auto it = operator_sessions.begin(); it != operator_sessions.end();) {
        if (it->second <= now) it = operator_sessions.erase(it);
        else ++it;
    }
    if (operator_sessions.size() >= 64) return {};
    static constexpr char digits[] = "0123456789abcdef";
    std::random_device random;
    std::string token;
    token.reserve(64);
    for (int word = 0; word < 8; ++word) {
        uint32_t value = random();
        for (int nibble = 0; nibble < 8; ++nibble) {
            token.push_back(digits[value & 15]);
            value >>= 4;
        }
    }
    if (!operator_sessions.emplace(token, now + 30 * day).second) return {};
    if (save_operator_sessions()) return token;
    operator_sessions.erase(token);
    return {};
}

std::string FeedbackStore::operator_session_key(std::string const &token) {
    if (!valid_hex(token, 64)) return {};
    const auto it = operator_sessions.find(token);
    return it != operator_sessions.end() && it->second > now_ms() ? operator_key : std::string();
}

bool FeedbackStore::revoke_operator_session(std::string const &token) {
    const auto it = operator_sessions.find(token);
    if (it == operator_sessions.end()) return true;
    const uint64_t expires = it->second;
    operator_sessions.erase(it);
    if (save_operator_sessions()) return true;
    operator_sessions.emplace(token, expires);
    return false;
}

std::string FeedbackStore::post_private_json(std::string const &name, std::string const &text,
                                              std::string const &source, std::string const &legacy_thread,
                                              std::string const &browser_owner) {
    const std::string thread = browser_owner.empty() ? legacy_thread : browser_chat_token(browser_owner);
    if (!browser_owner.empty() && thread.empty())
        return "{\"ok\":false,\"msg\":\"无效的留言凭证\"}";
    if (!private_writable || !salt)
        return "{\"ok\":false,\"msg\":\"私信暂不可用\"}";
    if (canonical(text).empty())
        return "{\"ok\":false,\"msg\":\"请输入有效的私信（最多240字）\"}";
    if (!thread.empty()) {
        if (!valid_hex(thread, thread_token_size))
            return "{\"ok\":false,\"msg\":\"无效的私聊凭证\"}";
        if (const Entry *existing = latest_in_thread(thread_id(thread));
            existing && !secret_matches(thread, existing->thread_token))
            return "{\"ok\":false,\"msg\":\"无效的私聊凭证\"}";
    }
    const uint64_t now = now_ms(), network = source_key(source);
    if (banned(network))
        return "{\"ok\":false,\"msg\":\"你已被禁止使用留言板\"}";
    unsigned recent = 0, global_recent = 0;
    for (auto it = private_entries.rbegin(); it != private_entries.rend(); ++it) {
        if (it->from_aqa) continue;
        const uint64_t age = now >= it->timestamp ? now - it->timestamp : 0;
        if (age >= day) continue;
        if (it->source == network) {
            ++recent;
            if (age < post_interval) return "{\"ok\":false,\"msg\":\"请十秒后再发私信\"}";
        }
        if (age < minute) ++global_recent;
    }
    if (recent >= 30 || global_recent >= 35)
        return "{\"ok\":false,\"msg\":\"私信次数已达限额，请稍后再试\"}";
    const bool valid_name = name.size() <= 200 && name.find_first_of("\r\n\t") == std::string::npos
        && !canonical(name).empty();
    Entry entry{0, now, valid_name ? name : "游客", text, network};
    entry.thread_token = thread;
    return append_private(std::move(entry));
}

std::string FeedbackStore::private_page_json(std::string const &key, uint32_t before) {
    if (!secret_matches(key, private_key))
        return "{\"ok\":false,\"msg\":\"收件箱密钥错误或未启用\"}";
    std::string out = "{\"ok\":true,\"entries\":[";
    uint32_t count = 0, last = 0, next = 0;
    std::unordered_set<std::string_view> seen;
    std::unordered_map<std::string_view, std::string const*> names;
    for (auto const &entry : private_entries)
        if (!entry.from_aqa && !entry.thread_token.empty())
            names[thread_id(entry.thread_token)] = &entry.author;
    for (auto i = private_entries.rbegin(); i != private_entries.rend(); ++i) {
        const auto id = thread_id(i->thread_token);
        if (!id.empty() && !seen.insert(id).second) continue;
        if (before && i->id >= before) continue;
        if (count == 30) { next = last; break; }
        if (count++) out += ',';
        const auto name = names.find(id);
        out += private_message_json(*i, name == names.end() ? i->author : *name->second);
        last = i->id;
    }
    return out + "],\"next_before\":" + std::to_string(next) + '}';
}

std::string FeedbackStore::private_chat_json(std::string const &legacy_thread, uint32_t before,
                                              std::string const &key, bool operator_view,
                                              std::string const &browser_owner) {
    if (operator_view && !secret_matches(key, private_key))
        return "{\"ok\":false,\"msg\":\"收件箱密钥错误或未启用\"}";
    const std::string thread = !operator_view && !browser_owner.empty()
        ? browser_chat_token(browser_owner) : legacy_thread;
    if (!valid_hex(thread, operator_view ? thread_id_size : thread_token_size))
        return "{\"ok\":false,\"msg\":\"无效的私聊凭证\"}";
    const auto id = thread_id(thread);
    const Entry *latest = latest_in_thread(id);
    if (!operator_view && latest && !secret_matches(thread, latest->thread_token))
        return "{\"ok\":false,\"msg\":\"无效的私聊凭证\"}";
    std::string out = "{\"ok\":true,\"entries\":[";
    uint32_t count = 0, last = 0, next = 0;
    for (auto i = private_entries.rbegin(); i != private_entries.rend(); ++i) {
        if (thread_id(i->thread_token) != id || (before && i->id >= before)) continue;
        if (count == 30) { next = last; break; }
        if (count++) out += ',';
        out += private_message_json(*i, i->from_aqa ? "aqa" : i->author);
        last = i->id;
    }
    return out + "],\"next_before\":" + std::to_string(next) + '}';
}

std::string FeedbackStore::private_post_thread_json(uint32_t id, std::string const &key) {
    if (!secret_matches(key, private_key))
        return "{\"ok\":false,\"msg\":\"收件箱密钥错误或未启用\"}";
    const Entry *post = public_post(id);
    if (!post) return "{\"ok\":false,\"msg\":\"留言不存在\"}";
    const std::string token = browser_chat_token(post->browser_owner);
    if (token.empty()) return "{\"ok\":false,\"msg\":\"这条留言没有浏览器收件凭证，请作者先发私信。\"}";
    const auto thread = thread_id(token);
    if (const Entry *latest = latest_in_thread(thread);
        latest && !secret_matches(token, latest->thread_token))
        return "{\"ok\":false,\"msg\":\"无法确认留言收件人。\"}";
    return "{\"ok\":true,\"thread\":" + json_string(std::string(thread))
        + ",\"author\":" + json_string(post->author) + '}';
}

std::string FeedbackStore::reply_private_json(std::string const &thread, std::string const &text,
                                              std::string const &key, uint32_t post_id) {
    if (!secret_matches(key, private_key))
        return "{\"ok\":false,\"msg\":\"收件箱密钥错误或未启用\"}";
    if (!private_writable || !valid_hex(thread, thread_id_size))
        return "{\"ok\":false,\"msg\":\"会话不可用\"}";
    const Entry *latest = latest_in_thread(thread);
    std::string token;
    std::string recipient = latest && latest->from_aqa ? latest->author : "aqa";
    if (post_id) {
        const Entry *post = public_post(post_id);
        if (!post || (token = browser_chat_token(post->browser_owner)).empty() || thread_id(token) != thread
            || (latest && !secret_matches(token, latest->thread_token)))
            return "{\"ok\":false,\"msg\":\"无法确认留言收件人，请重新打开会话。\"}";
        recipient = post->author;
    } else if (latest) {
        token = latest->thread_token;
    } else {
        return "{\"ok\":false,\"msg\":\"会话不存在\"}";
    }
    if (canonical(text).empty())
        return "{\"ok\":false,\"msg\":\"请输入有效的回复（最多240字）\"}";
    // The inbox uses the stored recipient label when the browser has yet to reply.
    Entry reply{0, now_ms(), std::move(recipient), text};
    reply.thread_token = std::move(token);
    reply.from_aqa = true;
    return append_private(std::move(reply));
}

std::string FeedbackStore::set_handled_json(uint32_t id, uint8_t handled, std::string const &key) {
    if (!moderator_key_matches(key))
        return "{\"ok\":false,\"msg\":\"密钥错误\"}";
    if (!writable)
        return "{\"ok\":false,\"msg\":\"留言板不可写\"}";
    if (id == 0)
        return "{\"ok\":false,\"msg\":\"无效留言\"}";
    handled = handled ? 1 : 0;
    Entry *found = nullptr;
    for (auto &e : entries) {
        if (e.id == id) { found = &e; break; }
    }
    if (!found)
        return "{\"ok\":false,\"msg\":\"留言不存在\"}";
    uint8_t prev = found->handled;
    found->handled = handled;
    std::string data = serialize();
    if (!write_board_file(backup, last_saved.empty() ? data : last_saved) || !write_board_file(file, data)) {
        found->handled = prev;
        return "{\"ok\":false,\"msg\":\"保存失败\"}";
    }
    last_saved = std::move(data);
    snapshot(now_ms());
    return "{\"ok\":true,\"msg\":\"已更新\",\"id\":" + std::to_string(id)
        + ",\"handled\":" + (handled ? "1" : "0") + '}';
}

std::string FeedbackStore::set_reply_json(uint32_t id, std::string const &text,
                                          std::string const &key) {
    if (!moderator_key_matches(key)) return "{\"ok\":false,\"msg\":\"密钥错误\"}";
    if (!writable) return "{\"ok\":false,\"msg\":\"留言板不可写\"}";
    if (canonical(text).empty()) return "{\"ok\":false,\"msg\":\"回复格式无效\"}";
    auto it = std::find_if(entries.begin(), entries.end(), [id](auto const &e) { return e.id == id; });
    if (it == entries.end()) return "{\"ok\":false,\"msg\":\"留言不存在\"}";
    if (it->reply != text) {
        std::string previous = std::exchange(it->reply, text);
        const uint64_t previous_timestamp = std::exchange(it->reply_timestamp, now_ms());
        std::string data = serialize();
        if (!write_board_file(backup, last_saved.empty() ? data : last_saved) || !write_board_file(file, data)) {
            it->reply = std::move(previous);
            it->reply_timestamp = previous_timestamp;
            return "{\"ok\":false,\"msg\":\"保存失败\"}";
        }
        last_saved = std::move(data);
        snapshot(now_ms());
    }
    return "{\"ok\":true,\"reply\":" + json_string(it->reply)
        + ",\"replyTimestamp\":" + std::to_string(it->reply_timestamp) + '}';
}

std::string FeedbackStore::delete_json(uint32_t id, std::string const &key) {
    if (!moderator_key_matches(key)) return "{\"ok\":false,\"msg\":\"密钥错误\"}";
    if (!writable) return "{\"ok\":false,\"msg\":\"留言板不可写\"}";
    auto it = std::find_if(entries.begin(), entries.end(), [id](auto const &e) { return e.id == id; });
    if (it == entries.end()) return "{\"ok\":false,\"msg\":\"留言不存在\"}";
    auto previous = entries;
    entries.erase(it);
    std::string data = serialize();
    if (!write_board_file(backup, last_saved.empty() ? data : last_saved) || !write_board_file(file, data)) {
        entries = std::move(previous);
        return "{\"ok\":false,\"msg\":\"保存失败\"}";
    }
    last_saved = std::move(data);
    snapshot(now_ms());
    return "{\"ok\":true}";
}

std::string FeedbackStore::ban_json(uint32_t id, bool purge, std::string const &key) {
    if (!moderator_key_matches(key)) return "{\"ok\":false,\"msg\":\"密钥错误\"}";
    if (!writable) return "{\"ok\":false,\"msg\":\"留言板不可写\"}";
    auto it = std::find_if(entries.begin(), entries.end(), [id](auto const &e) { return e.id == id; });
    if (it == entries.end()) return "{\"ok\":false,\"msg\":\"留言不存在\"}";
    const uint64_t network = it->source;
    if (network == 0)
        return "{\"ok\":false,\"msg\":\"这条留言没有记录来源 IP，无法拉黑\"}";
    const bool fresh = bans.count(network) == 0;
    if (fresh) {
        bans[network] = Ban{now_ms(), id, clip_note(it->text)};
        if (!save_bans()) {
            bans.erase(network);
            return "{\"ok\":false,\"msg\":\"保存黑名单失败\"}";
        }
    }
    std::string ids;
    uint32_t removed = 0;
    if (purge) {
        auto previous = entries;
        for (auto e = entries.begin(); e != entries.end();) {
            if (e->source != network) { ++e; continue; }
            if (removed++) ids += ',';
            ids += std::to_string(e->id);
            e = entries.erase(e);
        }
        if (removed) {
            std::string data = serialize();
            if (!write_board_file(backup, last_saved.empty() ? data : last_saved) || !write_board_file(file, data)) {
                entries = std::move(previous);
                return "{\"ok\":false,\"msg\":\"已拉黑，但删除留言时保存失败\"}";
            }
            last_saved = std::move(data);
            snapshot(now_ms());
        }
    }
    return "{\"ok\":true,\"fresh\":" + std::string(fresh ? "true" : "false") +
        ",\"removed\":" + std::to_string(removed) + ",\"ids\":[" + ids + "]}";
}

std::string FeedbackStore::unban_json(std::string const &source, std::string const &key) {
    if (!moderator_key_matches(key)) return "{\"ok\":false,\"msg\":\"密钥错误\"}";
    const uint64_t network = std::strtoull(source.c_str(), nullptr, 10);
    auto found = bans.find(network);
    if (found == bans.end()) return "{\"ok\":false,\"msg\":\"不在黑名单里\"}";
    Ban saved = std::move(found->second);
    bans.erase(found);
    if (!save_bans()) {
        bans[network] = std::move(saved);
        return "{\"ok\":false,\"msg\":\"保存黑名单失败\"}";
    }
    return "{\"ok\":true}";
}

std::string FeedbackStore::ban_list_json(std::string const &key) {
    if (!moderator_key_matches(key)) return "{\"ok\":false,\"msg\":\"密钥错误\"}";
    std::vector<std::pair<uint64_t, Ban const *>> rows;
    for (auto const &[network, ban] : bans) rows.emplace_back(network, &ban);
    std::sort(rows.begin(), rows.end(), [](auto const &a, auto const &b) {
        return a.second->timestamp > b.second->timestamp;
    });
    std::string out = "{\"ok\":true,\"bans\":[";
    for (size_t i = 0; i < rows.size(); ++i) {
        if (i) out += ',';
        out += "{\"source\":\"" + std::to_string(rows[i].first) + "\",\"timestamp\":" +
            std::to_string(rows[i].second->timestamp) + ",\"post\":" + std::to_string(rows[i].second->post) +
            ",\"note\":" + json_string(rows[i].second->note) + '}';
    }
    return out + "]}";
}

uint8_t FeedbackStore::supplement(std::string const &author, uint32_t id,
                                  std::string const &text, std::string const &browserOwner,
                                  std::string const &source) {
    if (author.empty() && !valid_hex(browserOwner, 64)) return kFeedbackNeedAccount;
    if (!writable) return kFeedbackStorageError;
    const std::string normalized = canonical(text);
    if (id == 0 || normalized.empty()) return kFeedbackInvalid;
    auto found = std::find_if(entries.begin(), entries.end(), [id](auto const &entry) {
        return entry.id == id;
    });
    if (found == entries.end()) return kFeedbackNotFound;
    const uint64_t network = source.empty() ? 0 : source_key(source);
    if (banned(network)) return kFeedbackBanned;
    const bool guest_label = found->author.find("（游戏昵称）-") != std::string::npos
        || found->author.rfind("游客-", 0) == 0;
    bool owns = false;
    if (!browserOwner.empty() && valid_hex(browserOwner, 64)) {
        if (!found->browser_owner.empty())
            owns = secret_matches(browserOwner, found->browser_owner);
        else if (guest_label && network && found->source == network)
            owns = true;
    } else if (!author.empty()) {
        owns = found->browser_owner.empty() && account_key(found->author) == account_key(author);
    }
    if (!owns) return kFeedbackNotOwner;
    if (found->browser_owner.empty() && !browserOwner.empty() && valid_hex(browserOwner, 64))
        found->browser_owner = browserOwner;
    if (found->supplements.size() >= max_supplements) return kFeedbackQuota;
    const auto now = now_ms();
    if (!found->supplements.empty()) {
        const auto &last = found->supplements.back();
        if (canonical(last.text) == normalized) return kFeedbackDuplicate;
        if (now < last.timestamp || now - last.timestamp < post_interval) return kFeedbackTooFast;
    }
    const auto oldHandled = std::exchange(found->handled, 0);
    const auto oldResolved = std::exchange(found->resolved, 0);
    found->supplements.push_back({now, text});
    std::string data = serialize();
    if (!write_board_file(backup, last_saved.empty() ? data : last_saved) || !write_board_file(file, data)) {
        found->supplements.pop_back();
        found->handled = oldHandled;
        found->resolved = oldResolved;
        return kFeedbackStorageError;
    }
    last_saved = std::move(data);
    snapshot(now);
    return kFeedbackPosted;
}

uint8_t FeedbackStore::set_resolved(std::string const &author, uint32_t id, uint8_t resolved) {
    if (author.empty()) return kFeedbackNeedAccount;
    if (!writable) return kFeedbackStorageError;
    if (id == 0) return kFeedbackInvalid;
    resolved = resolved ? 1 : 0;
    Entry *found = nullptr;
    for (auto &e : entries) {
        if (e.id == id) { found = &e; break; }
    }
    if (!found) return kFeedbackNotFound;
    if (account_key(found->author) != account_key(author)) return kFeedbackNotOwner;
    uint8_t prev = found->resolved;
    found->resolved = resolved;
    std::string data = serialize();
    if (!write_board_file(backup, last_saved.empty() ? data : last_saved) || !write_board_file(file, data)) {
        found->resolved = prev;
        return kFeedbackStorageError;
    }
    last_saved = std::move(data);
    snapshot(now_ms());
    return kFeedbackPosted;
}
#ifdef ASHFLOR_FEEDBACK_TEST
void FeedbackStore::set_test_time(uint64_t time) { test_time = time; }
#endif
