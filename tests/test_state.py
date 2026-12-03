"""Shared per-chat state: bounded growth, eviction order, serialization."""

import threading


def _fill_history(m, ids):
    for chat_id in ids:
        m.user_chats[(chat_id, True)] = object()


def test_prune_bounds_total_chats(bot_mod):
    m = bot_mod
    _fill_history(m, range(60))
    m._prune_state()
    remaining = {key[0] for key in m.user_chats}
    assert len(remaining) <= m.MAX_TRACKED_CHATS


def test_prune_evicts_oldest_first_and_keeps_active(bot_mod):
    m = bot_mod
    _fill_history(m, range(60))
    m._prune_state(keep_chat_id=59)
    remaining = {key[0] for key in m.user_chats}
    assert 59 in remaining
    assert remaining.isdisjoint(set(range(10)))
    assert set(range(10, 60)) <= remaining


def test_prune_drops_state_of_evicted_chats(bot_mod):
    m = bot_mod
    _fill_history(m, range(60))
    m.forced_skill[0] = "coding"
    m.injected_skills[0] = {"coding"}
    m.chat_turns[0] = 5
    m._prune_state()
    assert 0 not in m.forced_skill
    assert 0 not in m.injected_skills
    assert 0 not in m.chat_turns


def test_prune_bounds_orphan_state(bot_mod):
    """Pinned skills / locks without a live chat must not grow forever."""
    m = bot_mod
    for chat_id in range(80):
        m.forced_skill[chat_id] = "coding"
        m._chat_locks[chat_id] = threading.Lock()
    m._prune_state()
    assert len(m.forced_skill) <= m.MAX_TRACKED_CHATS
    assert len(m._chat_locks) <= m.MAX_TRACKED_CHATS


def test_prune_trims_rate_limit_windows(bot_mod):
    m = bot_mod
    m.message_times[1].append(0.0)
    m.last_message_at[1] = 0.0
    m._prune_state()
    assert 1 not in m.message_times
    assert 1 not in m.last_message_at


def test_chat_lock_is_reentrant_for_nested_clear(bot_mod):
    m = bot_mod
    lock = m.chat_lock(5)
    with lock:
        m.clear_chat(5)
    assert m.chat_lock(5) is lock
