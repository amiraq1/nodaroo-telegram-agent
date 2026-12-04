"""Telegram delivery helpers and Gemini response formatting."""

from __future__ import annotations

from collections.abc import Callable


def split_text(text: str, limit: int = 3900) -> list[str]:
    """Split text into chunks at most limit chars long, preferring line breaks."""
    chunks: list[str] = []
    while len(text) > limit:
        cut = text.rfind("\n", 0, limit)
        if cut < limit // 2:
            cut = limit
        chunks.append(text[:cut])
        text = text[cut:].lstrip("\n")
    if text:
        chunks.append(text)
    return chunks or ["(رد فارغ)"]


def send_reply(
    bot_obj: object,
    message: object,
    text: str,
    log_fn: Callable[[str, BaseException], None],
    scrub_fn: Callable[[str], str] | None = None,
) -> bool:
    """Reply to a Telegram message, logging any transport failure."""
    safe_text = scrub_fn(text) if scrub_fn is not None else text
    try:
        bot_obj.reply_to(message, safe_text)
        return True
    except Exception as error:
        log_fn("send", error)
        return False


def send_typing(
    bot_obj: object,
    chat_id: int,
    log_fn: Callable[[str, BaseException], None],
) -> None:
    """Best-effort typing indicator."""
    try:
        bot_obj.send_chat_action(chat_id, "typing")
    except Exception as error:
        log_fn("chat_action", error)


def send_long(
    bot_obj: object,
    message: object,
    text: str,
    max_chunks: int,
    truncation_note: str,
    log_fn: Callable[[str, BaseException], None],
    scrub_fn: Callable[[str], str] | None = None,
) -> int:
    """Send text in bounded chunks; report partial delivery and return sent count."""
    safe_text = scrub_fn(text) if scrub_fn is not None else text
    chunks = split_text(safe_text)
    if len(chunks) > max_chunks:
        chunks = chunks[:max_chunks]
        chunks[-1] = chunks[-1][: 3900 - len(truncation_note)] + truncation_note
    total = len(chunks)
    sent = 0
    for chunk in chunks:
        try:
            bot_obj.reply_to(message, chunk)
            sent += 1
        except Exception as error:
            log_fn("send", error)
            break
    if 0 < sent < total:
        send_reply(
            bot_obj,
            message,
            f"تم إرسال {sent} من {total} أجزاء فقط (خطأ في الإرسال).",
            log_fn,
            scrub_fn=scrub_fn,
        )
    return sent


def extract_sources(response: object) -> list[str]:
    """Extract up to 5 deduplicated grounding/URL-context URLs from a response."""
    urls: list[str] = []
    try:
        candidate = response.candidates[0]
    except (AttributeError, IndexError, TypeError):
        return urls
    grounding = getattr(candidate, "grounding_metadata", None)
    for chunk in getattr(grounding, "grounding_chunks", None) or []:
        web = getattr(chunk, "web", None)
        uri = getattr(web, "uri", None)
        if uri and uri not in urls:
            urls.append(uri)
    url_meta = getattr(candidate, "url_context_metadata", None)
    for item in getattr(url_meta, "url_metadata", None) or []:
        uri = getattr(item, "retrieved_url", None)
        if uri and uri not in urls:
            urls.append(uri)
    return urls[:5]


def format_response(
    response: object,
    max_reply_chars: int,
    truncation_note: str,
) -> str:
    """Format Gemini text, code execution output, and sources within max_reply_chars."""
    try:
        text = (getattr(response, "text", None) or "").strip()
    except Exception:
        text = ""
    parts: list[str] = []
    codes: list[str] = []
    outputs: list[str] = []
    try:
        for part in response.candidates[0].content.parts or []:
            if getattr(part, "text", None):
                parts.append(part.text)
            exec_code = getattr(part, "executable_code", None)
            if exec_code is not None and getattr(exec_code, "code", None):
                codes.append(exec_code.code.strip())
            result = getattr(part, "code_execution_result", None)
            if result is not None:
                out = getattr(result, "output", None)
                outcome = getattr(result, "outcome", None)
                if out and str(out).strip():
                    outputs.append(str(out).strip())
                elif outcome and "OK" not in str(outcome):
                    outputs.append(f"({outcome})")
    except (AttributeError, IndexError, TypeError):
        pass
    if not text:
        text = "\n\n".join(parts).strip()
    if not text and codes:
        text = "\n\n".join(f"```python\n{c}\n```" for c in codes if c)
    for output in outputs:
        if output and output not in text:
            text = (text + "\n\nنتيجة التنفيذ:\n" + output).strip()
    if not text:
        text = "ما وصلني رد من النموذج، جرّب مرة ثانية."
    sources = extract_sources(response)
    source_block = ""
    if sources:
        source_block = "\n\nالمصادر:\n" + "\n".join("- " + url for url in sources)
    if len(source_block) >= max_reply_chars:
        source_block = source_block[: max(0, max_reply_chars // 3)].rstrip()
    budget = max_reply_chars - len(source_block)
    if len(text) > budget:
        keep = max(0, budget - len(truncation_note))
        text = text[:keep].rstrip() + truncation_note
    return (text + source_block)[:max_reply_chars]
