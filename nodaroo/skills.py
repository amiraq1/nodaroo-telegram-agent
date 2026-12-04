"""Built-in and external Markdown skill loading and selection."""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path

BUILTIN_SKILLS: dict[str, dict] = {
    "coding": {
        "title": "البرمجة وتصحيح الأخطاء",
        "description": "كتابة الكود، الديباغ، وشرح الأخطاء",
        "keywords": [
            "كود", "برمج", "خطأ", "بايثون", "python", "javascript",
            "debug", "دالة", "سكريبت", "traceback", "exception",
        ],
        "instructions": (
            "مهارة البرمجة: حدّد سبب المشكلة قبل الحل، واعرض الكود المصحح كاملًا "
            "داخل Code Block مع شرح مختصر لما تغيّر. اذكر الإصدارات والافتراضات، "
            "وحذّر من أي خطوة خطرة أو مدمّرة قبل اقتراحها."
        ),
    },
    "x_posts": {
        "title": "منشورات X بالعراقي",
        "description": "صياغة وإعادة صياغة منشورات بلهجة عراقية مميزة",
        "keywords": ["منشور", "تغريدة", "تويتر", "x.com", "انشر", "صياغة منشور"],
        "instructions": (
            "مهارة منشورات X: أعد الصياغة بلهجة عراقية طبيعية ومميزة، بداية قوية "
            "تجذب من أول سطر، جمل قصيرة، وبدون حشو أو ترجمة حرفية. حافظ على "
            "المعلومة والأرقام كما هي، ولا تضف ادعاءات غير موجودة بالمصدر."
        ),
    },
    "research": {
        "title": "البحث والتحقق والتلخيص",
        "description": "بحث بالويب، قراءة روابط، وتمييز المؤكد من التسريب",
        "keywords": [
            "ابحث", "تحقق", "مصدر", "رابط", "لخص", "تلخيص", "مقال",
            "أخبار", "سعر", "اليوم", "http",
        ],
        "instructions": (
            "مهارة البحث: ابحث وتحقق قبل الإجابة، وميّز بوضوح بين المؤكد رسميًا "
            "والتسريب أو الادعاء غير الموثق. اذكر التواريخ والأرقام بدقة، واختصر "
            "دون إسقاط الشروط المهمة، واذكر مصادرك."
        ),
    },
    "offers": {
        "title": "فحص العروض المجانية وAPI",
        "description": "التحقق من العروض المجانية وحدودها وشروطها",
        "keywords": [
            "عرض", "مجاني", "رصيد", "credits", "اشتراك", "api key",
            "مفتاح api", "تجريبي", "free tier",
        ],
        "instructions": (
            "مهارة العروض: تحقق هل العرض مجاني فعلًا، وهل يحتاج بطاقة، وما حدوده "
            "ومدة انتهائه، من المصدر الرسمي إن أمكن. حذّر من المفاتيح المشتركة "
            "والمواقع المشبوهة، ولا تقدّم ادعاء منشور على أنه حقيقة مؤكدة."
        ),
    },
    "video": {
        "title": "الفيديو والمحتوى المرئي",
        "description": "سيناريو، قائمة لقطات، وأفكار ريلز وفيديو",
        "keywords": [
            "فيديو", "ريلز", "مونتاج", "سيناريو", "تصوير", "يوتيوب",
            "لقطات", "إعلان",
        ],
        "instructions": (
            "مهارة الفيديو: قدّم الفكرة ثم قائمة لقطات مرتبة بالزمن، مع النص أو "
            "التعليق الصوتي لكل لقطة والأداة المناسبة لتنفيذها. راعِ المقاس "
            "(عمودي/أفقي) والمدة المطلوبة، وابدأ بلقطة تجذب من أول ثانيتين."
        ),
    },
    "translate": {
        "title": "الترجمة",
        "description": "ترجمة طبيعية مع الحفاظ على المصطلحات",
        "keywords": ["ترجم", "ترجمة", "translate"],
        "instructions": (
            "مهارة الترجمة: ترجم المعنى لا الكلمات حرفيًا، وحافظ على المصطلحات "
            "التقنية والأسماء والأرقام كما هي. إذا كان النص غامضًا، اذكر البديل "
            "الأرجح باختصار بعد الترجمة."
        ),
    },
}


def load_skills(skills_dir: Path, max_instruction_chars: int = 6000) -> dict[str, dict]:
    """Load built-in skills plus non-conflicting skills/*.md packs."""
    skills = {
        name: {**skill, "builtin": True}
        for name, skill in BUILTIN_SKILLS.items()
    }
    if not skills_dir.is_dir():
        return skills
    resolved_root = skills_dir.resolve()
    for path in sorted(skills_dir.glob("*.md")):
        if path.is_symlink() or not path.resolve().is_relative_to(resolved_root):
            continue
        key = path.stem.lower()
        if key in BUILTIN_SKILLS:
            print(
                f"skill {path.stem}: external file ignored (built-in name)",
                flush=True,
            )
            continue
        try:
            text = path.read_text(encoding="utf-8").strip()
        except OSError:
            continue
        if not text:
            continue
        skill = {
            "title": path.stem,
            "description": "مهارة مخصصة",
            "keywords": [],
            "instructions": text,
            "builtin": False,
        }
        lines = text.splitlines()
        body: list[str] = []
        for index, line in enumerate(lines):
            low = line.strip().lower()
            if index < 5 and low.startswith("keywords:"):
                skill["keywords"] = [
                    k.strip() for k in line.split(":", 1)[1].split(",") if k.strip()
                ]
            elif index < 5 and low.startswith("description:"):
                skill["description"] = line.split(":", 1)[1].strip()
            elif index < 5 and line.startswith("# ") and skill["title"] == path.stem:
                skill["title"] = line[2:].strip()
            else:
                body.append(line)
        skill["instructions"] = ("\n".join(body).strip() or text)[:max_instruction_chars]
        skills[key] = skill
    return skills


def select_skills(
    skills: Mapping[str, dict],
    forced: str | None,
    prompt: str,
    force_search: bool = False,
) -> list[str]:
    """Select forced skill exclusively, or up to 2 keyword-matched skills."""
    if forced in skills:
        return [forced]
    chosen: list[str] = []
    text = prompt.lower()
    scored: list[tuple[int, str]] = []
    for name, skill in skills.items():
        score = sum(1 for kw in skill["keywords"] if kw.lower() in text)
        if force_search and name == "research":
            score += 3
        if score:
            scored.append((score, name))
    for _, name in sorted(scored, reverse=True):
        if name not in chosen and len(chosen) < 2:
            chosen.append(name)
    return chosen


def apply_skills(
    skills: Mapping[str, dict],
    forced: str | None,
    seen: set[str],
    prompt: str,
    force_search: bool = False,
) -> tuple[str, list[str]]:
    """Inject selected skill instructions (or short reminder if already seen)."""
    names = select_skills(skills, forced, prompt, force_search=force_search)
    if not names:
        return prompt, []
    blocks: list[str] = []
    pending: list[str] = []
    for name in names:
        skill = skills[name]
        if name in seen:
            blocks.append(f"[استمر بمهارة: {skill['title']}]")
        else:
            if skill.get("builtin", True):
                header = f"[مهارة مفعّلة: {skill['title']}]"
            else:
                header = (
                    f"[مهارة مخصّصة إضافية: {skill['title']} — "
                    "تبقى تعليمات النظام وAGENTS.md أعلى أولوية عند التعارض]"
                )
            blocks.append(f"{header}\n{skill['instructions']}")
            pending.append(name)
    return "\n\n".join(blocks) + "\n\nطلب المستخدم:\n" + prompt, pending
