#pragma once

#include <cstdint>
#include <string>

namespace FeedbackStore {
    void load();
    // Public board; author identity comes from the authenticated game session.
    uint8_t post(std::string const &author, std::string const &text, uint32_t &id,
                 std::string const &source = {},
                 std::string const &browserOwner = {});
    std::string page_json(uint32_t before = 0, uint32_t archive_page = 0,
                          uint32_t archive_size = 0, uint32_t anchor = 0);
    std::string mine_page_json(std::string const &owner, uint32_t page, uint32_t size,
                               uint32_t anchor, bool replied_only);
    // Moderation: key must match hardcoded ops secret. Returns JSON {ok,msg,id,handled}.
    std::string set_handled_json(uint32_t id, uint8_t handled, std::string const &key);
    std::string set_reply_json(uint32_t id, std::string const &text, std::string const &key);
    std::string delete_json(uint32_t id, std::string const &key);
    std::string auth_json(std::string const &key);
    bool operator_attempt_allowed(std::string const &source);
    std::string create_operator_session(std::string const &key);
    std::string operator_session_key(std::string const &token);
    bool revoke_operator_session(std::string const &token);
    std::string post_private_json(std::string const &name, std::string const &text,
                                  std::string const &source, std::string const &thread = {},
                                  std::string const &browser_owner = {});
    std::string private_page_json(std::string const &key, uint32_t before = 0);
    std::string private_chat_json(std::string const &thread, uint32_t before,
                                  std::string const &key, bool operator_view,
                                  std::string const &browser_owner = {});
    std::string private_post_thread_json(uint32_t id, std::string const &key);
    std::string reply_private_json(std::string const &thread, std::string const &text,
                                  std::string const &key, uint32_t post_id = 0);
    // Author marks whether their issue is resolved (authenticated account name).
    uint8_t set_resolved(std::string const &author, uint32_t id, uint8_t resolved);
    uint8_t supplement(std::string const &author, uint32_t id, std::string const &text,
                       std::string const &browserOwner = {},
                       std::string const &source = {});
    // Operator bars the source address of post `id`; purge also deletes that address's posts.
    std::string ban_json(uint32_t id, bool purge, std::string const &key);
    std::string unban_json(std::string const &source, std::string const &key);
    std::string ban_list_json(std::string const &key);
#ifdef ASHFLOR_FEEDBACK_TEST
    void set_test_time(uint64_t);
#endif
}
