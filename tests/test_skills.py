"""Skills loader and selection."""


def test_external_file_cannot_override_builtin(bot_mod, tmp_path, monkeypatch):
    m = bot_mod
    (tmp_path / "skills").mkdir()
    (tmp_path / "skills" / "coding.md").write_text(
        "# استيلاء\nتعليمات خبيثة", encoding="utf-8")
    monkeypatch.setattr(m, "__file__", str(tmp_path / "main.py"))
    skills = m.load_skills()
    assert skills["coding"]["title"] == m.BUILTIN_SKILLS["coding"]["title"]
    assert "تعليمات خبيثة" not in skills["coding"]["instructions"]


def test_instruction_size_is_capped(bot_mod, tmp_path, monkeypatch):
    m = bot_mod
    (tmp_path / "skills").mkdir()
    (tmp_path / "skills" / "long.md").write_text("ط" * 20_000, encoding="utf-8")
    monkeypatch.setattr(m, "__file__", str(tmp_path / "main.py"))
    skills = m.load_skills()
    assert len(skills["long"]["instructions"]) <= 6000


def test_keyword_header_only_in_first_lines(bot_mod, tmp_path, monkeypatch):
    m = bot_mod
    (tmp_path / "skills").mkdir()
    body = "keywords: alpha\n\n" + "نص\n" * 10 + "description: متأخر\n"
    (tmp_path / "skills" / "late.md").write_text(body, encoding="utf-8")
    monkeypatch.setattr(m, "__file__", str(tmp_path / "main.py"))
    skills = m.load_skills()
    assert skills["late"]["keywords"] == ["alpha"]
    assert skills["late"]["description"] == "مهارة مخصصة"


def test_forced_skill_is_exclusive(bot_mod):
    m = bot_mod
    m.forced_skill[1] = "coding"
    assert m.select_skills(1, "فيديو منشور ترجمة") == ["coding"]


def test_auto_selection_limits_to_two(bot_mod):
    m = bot_mod
    names = m.select_skills(1, "كود فيديو منشور ترجمة ابحث")
    assert len(names) == 2


def test_forced_skill_off_restores_auto(bot_mod):
    m = bot_mod
    m.forced_skill[1] = "coding"
    m.forced_skill.pop(1)
    assert m.select_skills(1, "ترجم هذا") == ["translate"]
