import argparse
from collections import Counter
from datetime import datetime
import html
import json
import os
from pathlib import Path
import re
import subprocess
import sys

IGNORED_DIRS = {
    ".git", ".svn", ".hg", ".vs", ".vscode",
    "Debug", "Release", "x64", "x86", "Win32", "bin", "obj",
    "ipch", "node_modules", "__pycache__",
}

CPP_VS2005_EXTS = {
    # C / C++
    ".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx",
    ".inl", ".tpp", ".ipp", ".asm", ".inc",
    # Recursos Windows / MFC / ATL / COM
    ".rc", ".rc2", ".rh", ".dlg", ".def", ".idl", ".odl", ".rgs", ".mc",
    # Projeto / Build VS 2005
    ".vcproj", ".sln", ".vsprops", ".manifest", ".dsp", ".dsw", ".mak", ".mk",
    # Config / Scripts / Docs
    ".xml", ".ini", ".cfg", ".bat", ".cmd", ".txt",
}

BINARY_EXTS = {
    ".exe", ".dll", ".lib", ".obj", ".pdb", ".ilk", ".exp", ".idb",
    ".suo", ".ncb", ".sdf", ".opensdf", ".pch", ".res", ".aps",
    ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".cur", ".tif",
    ".zip", ".rar", ".7z", ".tar", ".gz", ".pdf", ".doc", ".docx",
    ".xls", ".xlsx", ".bin", ".dat", ".wav", ".mp3", ".avi", ".mp4",
}

# Caracteres Unicode correspondentes aos bytes 0x80-0x9F no Windows-1252
# (necessário para detectar mojibake de maiúsculas acentuadas como Ã‡, Ãƒ, Ã‰, Ã“, Ãš)
CP1252_80_9F = (
    "\u20ac\u201a\u0192\u201e\u2026\u2020\u2021\u02c6\u2030\u0160\u2039"
    "\u0152\u017d\u2018\u2019\u201c\u201d\u2022\u2013\u2014\u02dc\u2122"
    "\u0161\u203a\u0153\u017e\u0178"
)

MOJIBAKE_RE = re.compile(
    rf"(?:Ã[\xa0-\xbf{re.escape(CP1252_80_9F)}]"
    r"|Â[\xa0-\xbf]"
    r"|â€[\u0153\u201d\u2122\u00a6\u201c\u2013\u2014\u02dc\u00a2]"
    r"|ï»¿)"
)

PRAGMA_CODEPAGE_RE = re.compile(
    r"#\s*pragma\s+code_page\s*\(\s*(\d+)\s*\)", re.IGNORECASE
)
XML_ENCODING_RE = re.compile(
    rb'<\?xml[^>]*encoding=["\']([^"\']+)["\']', re.IGNORECASE
)


def is_binary_chunk(data: bytes) -> bool:
    return b"\x00" in data[:8192]


def find_line_samples(text: str, pattern: re.Pattern, max_samples: int = 8) -> list[dict]:
    samples = []
    for idx, line in enumerate(text.splitlines(), start=1):
        if pattern.search(line):
            samples.append({"line": idx, "text": line.strip()[:140]})
            if len(samples) >= max_samples:
                break
    return samples


def analyze_bytes(raw: bytes, ext: str) -> dict | None:
    """
    Analisa bytes brutos considerando particularidades de projetos C++ / VS 2005.
    Retorna None se o arquivo estiver OK em Windows-1252.
    """
    if not raw:
        return None

    ext = ext.lower()
    has_utf8_bom = raw.startswith(b"\xef\xbb\xbf")
    has_utf16_le = raw.startswith(b"\xff\xfe")
    has_utf16_be = raw.startswith(b"\xfe\xff")
    has_utf16_bom = has_utf16_le or has_utf16_be

    # VS 2005 gera arquivos .sln com BOM UTF-8 por padrão; se o resto for ASCII puro, está OK.
    if ext == ".sln" and has_utf8_bom and raw[3:].isascii():
        return None

    # Tratamento especial para UTF-16 (comum em arquivos .rc / .rc2 gerados pelo editor de recursos)
    if has_utf16_bom:
        issues = [{
            "type": "UTF16_BOM",
            "detail": (
                "Arquivo em UTF-16 (em .rc/.rc2 pode ser suportado pelo compilador de recursos, "
                "mas diverge do padrão Windows-1252)"
                if ext in {".rc", ".rc2"}
                else "Arquivo salvo em UTF-16 em vez de Windows-1252"
            ),
            "samples": [],
        }]
        has_invalid_chars = False
        try:
            u16_text = raw.decode("utf-16")
            fffd_samples = find_line_samples(u16_text, re.compile("\ufffd"))
            if fffd_samples:
                has_invalid_chars = True
                issues.append({
                    "type": "CARACTERE_CORROMPIDO_FFFD",
                    "detail": "Contém caractere de substituição '' (U+FFFD) dentro do arquivo UTF-16",
                    "samples": fffd_samples,
                })
            mojibake_samples = find_line_samples(u16_text, MOJIBAKE_RE)
            if mojibake_samples:
                has_invalid_chars = True
                issues.append({
                    "type": "POSSIVEL_MOJIBAKE",
                    "detail": "Sequências típicas de mojibake encontradas no arquivo UTF-16",
                    "samples": mojibake_samples,
                })
        except UnicodeDecodeError as exc:
            has_invalid_chars = True
            issues.append({
                "type": "UTF16_INVALIDO",
                "detail": f"Erro ao decodificar UTF-16 na posição {exc.start}: {exc.reason}",
                "samples": [],
            })

        category = (
            "ENCODING_DIFERENTE_E_CORROMPIDO"
            if has_invalid_chars
            else "ENCODING_DIFERENTE"
        )
        return {
            "category": category,
            "has_wrong_encoding": True,
            "has_invalid_chars": has_invalid_chars,
            "file_note": "UTF-16 com BOM",
            "issues": issues,
        }

    # Ignora binários
    if is_binary_chunk(raw):
        return None

    # ASCII puro sem BOM é 100% compatível com Windows-1252
    if raw.isascii() and not has_utf8_bom:
        return None

    issues = []
    has_wrong_encoding = False
    has_invalid_chars = False
    notes = []

    if has_utf8_bom:
        has_wrong_encoding = True
        issues.append({
            "type": "UTF8_BOM",
            "detail": "Arquivo contém BOM UTF-8 (EF BB BF)",
            "samples": [],
        })

    # 1. Caractere de substituição U+FFFD (EF BF BD em UTF-8)
    if b"\xef\xbf\xbd" in raw:
        has_invalid_chars = True
        decoded_lossy = raw.decode("utf-8", errors="replace")
        issues.append({
            "type": "CARACTERE_CORROMPIDO_FFFD",
            "detail": "Contém caractere de substituição '' (U+FFFD) — caractere original perdido ao salvar",
            "samples": find_line_samples(decoded_lossy, re.compile("\ufffd")),
        })

    # 2. Decodificação estrita em Windows-1252
    cp1252_text = None
    try:
        cp1252_text = raw.decode("cp1252")
    except UnicodeDecodeError as exc:
        has_invalid_chars = True
        issues.append({
            "type": "INVALIDO_CP1252",
            "detail": f"Byte inválido em Windows-1252 na posição {exc.start}: {exc.reason}",
            "samples": [],
        })

    # 3. Testa se foi salvo como UTF-8 válido contendo caracteres não-ASCII
    is_valid_utf8 = False
    utf8_text = None
    content_no_bom = raw[3:] if has_utf8_bom else raw
    if not content_no_bom.isascii():
        try:
            utf8_text = content_no_bom.decode("utf-8")
            is_valid_utf8 = True
            has_wrong_encoding = True
            issues.append({
                "type": "SALVO_COMO_UTF8",
                "detail": "Arquivo com acentuação/símbolos salvo em UTF-8 em vez de Windows-1252",
                "samples": find_line_samples(utf8_text, re.compile(r"[^\x00-\x7f]")),
            })
        except UnicodeDecodeError:
            pass

    text_for_inspection = utf8_text if is_valid_utf8 else cp1252_text

    # 4. Verificações específicas para .rc / .rc2 (#pragma code_page)
    if ext in {".rc", ".rc2"} and text_for_inspection:
        cp_match = PRAGMA_CODEPAGE_RE.search(text_for_inspection)
        if cp_match:
            declared_cp = cp_match.group(1)
            notes.append(f"#pragma code_page({declared_cp})")
            if declared_cp == "1252" and (is_valid_utf8 or has_utf8_bom):
                has_wrong_encoding = True
                issues.append({
                    "type": "RC_CODEPAGE_CONFLITO",
                    "detail": (
                        "Arquivo .rc declara #pragma code_page(1252), mas está salvo em UTF-8 "
                        "(causa textos quebrados em diálogos/menus no VS 2005)"
                    ),
                    "samples": find_line_samples(text_for_inspection, PRAGMA_CODEPAGE_RE, max_samples=2),
                })

    # 5. Verificação específica para XML / .vcproj / .manifest
    if ext in {".vcproj", ".xml", ".manifest", ".vsprops"}:
        xml_match = XML_ENCODING_RE.search(raw[:256])
        if xml_match:
            declared_enc = xml_match.group(1).decode("ascii", errors="ignore")
            notes.append(f'XML encoding="{declared_enc}"')
            if declared_enc.lower() in {"windows-1252", "cp1252", "iso-8859-1"} and (is_valid_utf8 or has_utf8_bom):
                has_wrong_encoding = True
                issues.append({
                    "type": "XML_ENCODING_CONFLITO",
                    "detail": f'Cabeçalho XML declara "{declared_enc}", mas o arquivo está salvo em UTF-8',
                    "samples": [],
                })

    # 6. Mojibake (dupla codificação ou UTF-8 gravado em arquivo cp1252)
    if text_for_inspection:
        mojibake_samples = find_line_samples(text_for_inspection, MOJIBAKE_RE)
        if mojibake_samples:
            has_invalid_chars = True
            issues.append({
                "type": "POSSIVEL_MOJIBAKE",
                "detail": "Sequências típicas de UTF-8 mal decodificado (ex: Ã§, Ã£, Ã©, Ã‡, Ãƒ)",
                "samples": mojibake_samples,
            })

    if not issues:
        return None

    if has_wrong_encoding and has_invalid_chars:
        category = "ENCODING_DIFERENTE_E_CORROMPIDO"
    elif has_wrong_encoding:
        category = "ENCODING_DIFERENTE"
    else:
        category = "ENCODING_CERTO_COM_CARACTERES_INVALIDOS"

    return {
        "category": category,
        "has_wrong_encoding": has_wrong_encoding,
        "has_invalid_chars": has_invalid_chars,
        "file_note": " | ".join(notes) if notes else None,
        "issues": issues,
    }


def get_git_root(path: Path) -> Path | None:
    try:
        res = subprocess.run(
            ["git", "-C", str(path), "rev-parse", "--show-toplevel"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=True,
        )
        return Path(res.stdout.strip())
    except (subprocess.CalledProcessError, FileNotFoundError):
        return None


def get_file_commits(git_root: Path, rel_posix: str, max_commits: int) -> list[dict]:
    cmd = [
        "git", "-C", str(git_root),
        "-c", "core.quotepath=false",
        "log", "--follow",
        f"-n{max_commits}",
        "--date=short",
        "--format=__COMMIT__%H|%ad|%an|%ae|%s",
        "--name-only",
        "--", rel_posix,
    ]
    res = subprocess.run(
        cmd, capture_output=True, text=True, encoding="utf-8", errors="replace"
    )
    if res.returncode != 0:
        return []

    commits = []
    current = None
    for line in res.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        if line.startswith("__COMMIT__"):
            parts = line[len("__COMMIT__"):].split("|", 4)
            if len(parts) == 5:
                current = {
                    "hash": parts[0],
                    "short_hash": parts[0][:8],
                    "date": parts[1],
                    "author": parts[2],
                    "email": parts[3],
                    "subject": parts[4],
                    "path": rel_posix,
                }
                commits.append(current)
        elif current is not None:
            current["path"] = line
            current = None

    return commits


def get_git_blob(git_root: Path, commit_hash: str, path_in_commit: str) -> bytes | None:
    res = subprocess.run(
        [
            "git", "-C", str(git_root),
            "-c", "core.quotepath=false",
            "show", f"{commit_hash}:{path_in_commit}",
        ],
        capture_output=True,
    )
    if res.returncode != 0:
        return None
    return res.stdout


def strip_commit_internal(commit: dict | None) -> dict | None:
    if not commit:
        return None
    return {
        "hash": commit["hash"],
        "short_hash": commit["short_hash"],
        "date": commit["date"],
        "author": commit["author"],
        "email": commit["email"],
        "subject": commit["subject"],
    }


def find_introducing_commit(
    git_root: Path,
    file_path: Path,
    ext: str,
    current_analysis: dict,
    max_commits: int,
) -> dict:
    try:
        rel_posix = file_path.resolve().relative_to(git_root.resolve()).as_posix()
    except ValueError:
        return {"status": "FORA_DO_REPO", "introduced_commit": None, "corruption_commit": None}

    commits = get_file_commits(git_root, rel_posix, max_commits)
    if not commits:
        return {"status": "NAO_RASTREADO", "introduced_commit": None, "corruption_commit": None}

    head_blob = get_git_blob(git_root, commits[0]["hash"], commits[0]["path"])
    head_analysis = analyze_bytes(head_blob, ext) if head_blob is not None else None

    if head_blob is not None and head_analysis is None:
        return {
            "status": "ALTERACAO_LOCAL",
            "introduced_commit": None,
            "corruption_commit": None,
        }

    current_has_corrupt = current_analysis["has_invalid_chars"]
    introduced = commits[0]
    corruption = None
    corruption_local = False
    found_corruption_origin = False

    if current_has_corrupt:
        if head_analysis and head_analysis["has_invalid_chars"]:
            corruption = commits[0]
        else:
            corruption_local = True
            found_corruption_origin = True

    status = None
    for commit in commits[1:]:
        blob = get_git_blob(git_root, commit["hash"], commit["path"])
        if blob is None:
            continue

        analysis = analyze_bytes(blob, ext)

        if current_has_corrupt and not found_corruption_origin:
            if analysis is None or not analysis["has_invalid_chars"]:
                found_corruption_origin = True
            else:
                corruption = commit

        if analysis is None:
            status = "ENCONTRADO"
            break

        introduced = commit

    if status is None:
        status = "DESDE_A_CRIACAO" if len(commits) < max_commits else "LIMITE_HISTORICO_ATINGIDO"

    # Só retorna corruption_commit separadamente se diferir do introduced_commit
    corruption_out = None
    if corruption_local:
        corruption_out = {"status": "ALTERACAO_LOCAL"}
    elif corruption and corruption["hash"] != introduced["hash"]:
        corruption_out = strip_commit_internal(corruption)

    return {
        "status": status,
        "introduced_commit": strip_commit_internal(introduced),
        "corruption_commit": corruption_out,
    }


def scan_project(
    root: Path,
    extensions: set[str] | None,
    all_text: bool,
    use_git: bool,
    max_commits: int,
) -> dict:
    git_root = get_git_root(root) if use_git else None
    scanned = 0
    candidate_problems = []

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in IGNORED_DIRS]

        for filename in sorted(filenames):
            file_path = Path(dirpath) / filename
            ext = file_path.suffix.lower()

            if extensions is not None:
                if ext not in extensions:
                    continue
            elif not all_text:
                if ext not in CPP_VS2005_EXTS:
                    continue
            elif ext in BINARY_EXTS:
                continue

            scanned += 1
            try:
                raw = file_path.read_bytes()
            except OSError as exc:
                candidate_problems.append({
                    "file_path": file_path,
                    "rel_path": file_path.relative_to(root).as_posix(),
                    "extension": ext or "(sem extensão)",
                    "analysis": {
                        "category": "ERRO_LEITURA",
                        "has_wrong_encoding": False,
                        "has_invalid_chars": False,
                        "file_note": None,
                        "issues": [{"type": "ERRO_LEITURA", "detail": str(exc), "samples": []}],
                    },
                })
                continue

            analysis = analyze_bytes(raw, ext)
            if analysis:
                candidate_problems.append({
                    "file_path": file_path,
                    "rel_path": file_path.relative_to(root).as_posix(),
                    "extension": ext or "(sem extensão)",
                    "analysis": analysis,
                })

    total_probs = len(candidate_problems)
    print(f"Arquivos analisados: {scanned} | Inconsistências encontradas: {total_probs}")

    files_out = []
    for idx, item in enumerate(candidate_problems, start=1):
        if git_root and item["analysis"]["category"] != "ERRO_LEITURA":
            print(
                f"\rInvestigando Git ({idx}/{total_probs}): {item['rel_path'][:60]:<60}",
                end="",
                flush=True,
            )
            git_info = find_introducing_commit(
                git_root=git_root,
                file_path=item["file_path"],
                ext=item["extension"],
                current_analysis=item["analysis"],
                max_commits=max_commits,
            )
        else:
            git_info = None

        files_out.append({
            "path": item["rel_path"],
            "extension": item["extension"],
            "category": item["analysis"]["category"],
            "file_note": item["analysis"]["file_note"],
            "git": git_info,
            "issues": item["analysis"]["issues"],
        })

    if git_root and total_probs > 0:
        print()

    categories_summary = dict(sorted(Counter(f["category"] for f in files_out).items()))
    extensions_summary = dict(sorted(Counter(f["extension"] for f in files_out).items()))

    # Agrupa commits ofensores
    commit_buckets: dict[str, dict] = {}
    for f in files_out:
        g = f.get("git")
        if not g:
            continue
        c = g.get("introduced_commit")
        if not c:
            continue
        h = c["hash"]
        if h not in commit_buckets:
            commit_buckets[h] = {
                **c,
                "status_counts": Counter(),
                "files_count": 0,
            }
        commit_buckets[h]["files_count"] += 1
        commit_buckets[h]["status_counts"][g["status"]] += 1

    commits_summary = []
    for entry in sorted(commit_buckets.values(), key=lambda x: (-x["files_count"], x["date"])):
        commits_summary.append({
            "hash": entry["hash"],
            "short_hash": entry["short_hash"],
            "date": entry["date"],
            "author": entry["author"],
            "email": entry["email"],
            "subject": entry["subject"],
            "files_count": entry["files_count"],
            "status_counts": dict(entry["status_counts"]),
        })

    return {
        "metadata": {
            "generated_at": datetime.now().isoformat(timespec="seconds"),
            "project_root": str(root.resolve()),
            "git_root": str(git_root.resolve()) if git_root else None,
            "expected_encoding": "Windows-1252 (cp1252)",
            "scanned_files": scanned,
            "problem_files": len(files_out),
            "categories_summary": categories_summary,
            "extensions_summary": extensions_summary,
            "commits_summary": commits_summary,
        },
        "files": files_out,
    }


CATEGORY_META = {
    "ENCODING_DIFERENTE_E_CORROMPIDO": ("Encoding diferente + corrompido", "badge-red"),
    "ENCODING_CERTO_COM_CARACTERES_INVALIDOS": ("cp1252 com caracteres inválidos", "badge-amber"),
    "ENCODING_DIFERENTE": ("Encoding diferente (íntegro)", "badge-blue"),
    "ERRO_LEITURA": ("Erro de leitura", "badge-gray"),
}

GIT_STATUS_LABELS = {
    "ENCONTRADO": "Introduzido no commit",
    "DESDE_A_CRIACAO": "Presente desde a criação do arquivo",
    "LIMITE_HISTORICO_ATINGIDO": "Presente até o limite de histórico",
    "ALTERACAO_LOCAL": "Apenas nas alterações locais (não commitado)",
    "NAO_RASTREADO": "Arquivo não rastreado no Git",
    "FORA_DO_REPO": "Arquivo fora do repositório Git",
}


def render_html(report: dict) -> str:
    meta = report["metadata"]
    files = report["files"]
    cats = meta["categories_summary"]
    exts = meta["extensions_summary"]
    commits = meta["commits_summary"]

    esc = html.escape

    # Opções de filtros
    ext_options = "\n".join(
        f'<option value="{esc(e)}">{esc(e)} ({count})</option>'
        for e, count in exts.items()
    )

    # Tabela de commits ofensores
    commit_rows_html = []
    for c in commits[:30]:
        commit_rows_html.append(
            f'<tr class="commit-row" data-commit="{esc(c["short_hash"])}" title="Clique para filtrar os arquivos deste commit">'
            f'<td><code>{esc(c["short_hash"])}</code></td>'
            f'<td>{esc(c["date"])}</td>'
            f'<td>{esc(c["author"])}</td>'
            f'<td>{esc(c["subject"])}</td>'
            f'<td class="num"><strong>{c["files_count"]}</strong></td>'
            f"</tr>"
        )

    commits_section = ""
    if commit_rows_html:
        commits_section = f"""
        <section class="panel">
          <div class="panel-header">
            <h2>Commits que introduziram mais inconsistências</h2>
            <span class="hint">Clique em uma linha para filtrar os arquivos pelo commit</span>
          </div>
          <div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Commit</th>
                  <th>Data</th>
                  <th>Autor</th>
                  <th>Mensagem</th>
                  <th class="num">Arquivos</th>
                </tr>
              </thead>
              <tbody>
                {"".join(commit_rows_html)}
              </tbody>
            </table>
          </div>
        </section>
        """

    # Cards colapsáveis por arquivo
    file_cards_html = []
    for f in files:
        cat_key = f["category"]
        cat_label, badge_cls = CATEGORY_META.get(cat_key, (cat_key, "badge-gray"))
        git = f.get("git")

        git_badge = ""
        git_block = ""
        search_tokens = [f["path"], f["extension"], cat_key, cat_label]

        if git:
            st = git["status"]
            st_label = GIT_STATUS_LABELS.get(st, st)
            c = git.get("introduced_commit")
            if c:
                git_badge = f'<span class="git-pill">{esc(c["short_hash"])} · {esc(c["date"])} · {esc(c["author"])}</span>'
                search_tokens.extend([c["hash"], c["short_hash"], c["author"], c["subject"], c["date"]])
                git_block = (
                    f'<div class="git-box">'
                    f'<div><strong>Git ({esc(st_label)}):</strong> '
                    f'<code>{esc(c["short_hash"])}</code> ({esc(c["date"])}) — '
                    f'{esc(c["author"])} — &ldquo;{esc(c["subject"])}&rdquo;</div>'
                )
                cc = git.get("corruption_commit")
                if cc:
                    if cc.get("status") == "ALTERACAO_LOCAL":
                        git_block += '<div class="git-corrupt"><strong>Corrupção dos caracteres:</strong> introduzida nas alterações locais (não commitadas)</div>'
                    else:
                        search_tokens.extend([cc["short_hash"], cc["author"]])
                        git_block += (
                            f'<div class="git-corrupt"><strong>Corrupção dos caracteres:</strong> '
                            f'<code>{esc(cc["short_hash"])}</code> ({esc(cc["date"])}) — '
                            f'{esc(cc["author"])} — &ldquo;{esc(cc["subject"])}&rdquo;</div>'
                        )
                git_block += "</div>"
            else:
                git_badge = f'<span class="git-pill">{esc(st_label)}</span>'
                git_block = f'<div class="git-box"><strong>Git:</strong> {esc(st_label)}</div>'

        note_html = f'<span class="note-pill">{esc(f["file_note"])}</span>' if f.get("file_note") else ""

        issues_html = []
        for iss in f["issues"]:
            samples_html = ""
            if iss["samples"]:
                rows = "".join(
                    f'<li><span class="ln">L{s["line"]}</span><code>{esc(s["text"])}</code></li>'
                    for s in iss["samples"]
                )
                samples_html = f'<ul class="samples">{rows}</ul>'
            issues_html.append(
                f'<div class="issue">'
                f'<div class="issue-head"><span class="issue-type">{esc(iss["type"])}</span> {esc(iss["detail"])}</div>'
                f"{samples_html}"
                f"</div>"
            )

        search_attr = esc(" ".join(search_tokens).lower())
        file_cards_html.append(
            f'<details class="file-card" data-category="{esc(cat_key)}" data-ext="{esc(f["extension"])}" data-search="{search_attr}">'
            f"<summary>"
            f'<span class="file-path">{esc(f["path"])}</span>'
            f'<span class="summary-meta">{note_html}<span class="ext-pill">{esc(f["extension"])}</span>'
            f'<span class="badge {badge_cls}">{esc(cat_label)}</span>{git_badge}</span>'
            f"</summary>"
            f'<div class="file-body">{git_block}{"".join(issues_html)}</div>'
            f"</details>"
        )

    files_body = (
        "\n".join(file_cards_html)
        if file_cards_html
        else '<div class="empty">Nenhuma inconsistência de encoding encontrada.</div>'
    )

    return f"""<!DOCTYPE html>
<html lang="pt-BR">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Relatório de Encoding (Windows-1252) — C++ / VS 2005</title>
<style>
  :root {{
    --bg: #0d1117;
    --panel: #161b22;
    --panel-alt: #1c2128;
    --border: #30363d;
    --text: #e6edf3;
    --muted: #8b949e;
    --red: #f85149;
    --red-bg: rgba(248, 81, 73, 0.14);
    --amber: #d29922;
    --amber-bg: rgba(210, 153, 34, 0.14);
    --blue: #58a6ff;
    --blue-bg: rgba(88, 166, 255, 0.14);
    --green: #3fb950;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    padding: 24px;
    background: var(--bg);
    color: var(--text);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    line-height: 1.5;
  }}
  .container {{ max-width: 1280px; margin: 0 auto; }}
  header {{ margin-bottom: 20px; }}
  h1 {{ margin: 0 0 6px; font-size: 1.5rem; }}
  h2 {{ margin: 0; font-size: 1.05rem; }}
  .meta-line {{ color: var(--muted); font-size: 0.88rem; word-break: break-all; }}
  .kpis {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(190px, 1fr));
    gap: 12px;
    margin-bottom: 20px;
  }}
  .kpi {{
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 14px 16px;
  }}
  .kpi-label {{ color: var(--muted); font-size: 0.8rem; text-transform: uppercase; letter-spacing: 0.04em; }}
  .kpi-val {{ font-size: 1.7rem; font-weight: 700; margin-top: 4px; }}
  .kpi-red .kpi-val {{ color: var(--red); }}
  .kpi-amber .kpi-val {{ color: var(--amber); }}
  .kpi-blue .kpi-val {{ color: var(--blue); }}
  .panel {{
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 16px;
    margin-bottom: 20px;
  }}
  .panel-header {{
    display: flex;
    justify-content: space-between;
    align-items: baseline;
    flex-wrap: wrap;
    gap: 8px;
    margin-bottom: 12px;
  }}
  .hint {{ color: var(--muted); font-size: 0.82rem; }}
  .table-wrap {{ overflow-x: auto; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 0.88rem; }}
  th, td {{ text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--border); }}
  th {{ color: var(--muted); font-weight: 600; }}
  td.num, th.num {{ text-align: right; }}
  tr.commit-row {{ cursor: pointer; }}
  tr.commit-row:hover {{ background: var(--panel-alt); }}
  .toolbar {{
    display: flex;
    flex-wrap: wrap;
    gap: 10px;
    align-items: center;
    margin-bottom: 14px;
  }}
  input, select, button {{
    background: var(--bg);
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 8px 10px;
    font-size: 0.88rem;
  }}
  input[type="search"] {{ flex: 1 1 260px; }}
  button {{ cursor: pointer; background: var(--panel-alt); }}
  button:hover {{ border-color: var(--blue); }}
  .count-label {{ color: var(--muted); font-size: 0.85rem; margin-left: auto; }}
  details.file-card {{
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 8px;
    margin-bottom: 8px;
  }}
  details.file-card[open] {{ border-color: #484f58; }}
  details.file-card summary {{
    list-style: none;
    cursor: pointer;
    padding: 11px 14px;
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }}
  details.file-card summary::-webkit-details-marker {{ display: none; }}
  details.file-card summary:hover {{ background: var(--panel-alt); border-radius: 8px; }}
  .file-path {{ font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-weight: 600; font-size: 0.9rem; }}
  .summary-meta {{ display: flex; flex-wrap: wrap; gap: 6px; align-items: center; }}
  .badge, .ext-pill, .git-pill, .note-pill {{
    font-size: 0.76rem;
    padding: 2px 8px;
    border-radius: 999px;
    border: 1px solid transparent;
    white-space: nowrap;
  }}
  .badge-red {{ color: var(--red); background: var(--red-bg); border-color: rgba(248,81,73,0.35); }}
  .badge-amber {{ color: var(--amber); background: var(--amber-bg); border-color: rgba(210,153,34,0.35); }}
  .badge-blue {{ color: var(--blue); background: var(--blue-bg); border-color: rgba(88,166,255,0.35); }}
  .badge-gray {{ color: var(--muted); background: var(--panel-alt); border-color: var(--border); }}
  .ext-pill {{ color: var(--text); background: var(--bg); border-color: var(--border); font-family: monospace; }}
  .git-pill {{ color: var(--muted); background: var(--bg); border-color: var(--border); }}
  .note-pill {{ color: #d2a8ff; background: rgba(210,168,255,0.12); border-color: rgba(210,168,255,0.3); font-family: monospace; }}
  .file-body {{
    padding: 12px 14px 14px;
    border-top: 1px solid var(--border);
    background: var(--bg);
    border-radius: 0 0 8px 8px;
  }}
  .git-box {{
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 8px 12px;
    font-size: 0.85rem;
    margin-bottom: 10px;
  }}
  .git-corrupt {{ margin-top: 4px; color: var(--red); }}
  .issue {{ margin-bottom: 10px; }}
  .issue:last-child {{ margin-bottom: 0; }}
  .issue-head {{ font-size: 0.88rem; margin-bottom: 6px; }}
  .issue-type {{
    display: inline-block;
    font-family: monospace;
    font-size: 0.78rem;
    padding: 1px 6px;
    border-radius: 4px;
    background: var(--panel-alt);
    border: 1px solid var(--border);
    margin-right: 6px;
  }}
  ul.samples {{
    margin: 0;
    padding: 6px 10px;
    list-style: none;
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 6px;
    font-family: ui-monospace, SFMono-Regular, Consolas, monospace;
    font-size: 0.8rem;
    overflow-x: auto;
  }}
  ul.samples li {{ padding: 2px 0; white-space: pre; }}
  .ln {{ color: var(--muted); display: inline-block; min-width: 48px; user-select: none; }}
  code {{ font-family: ui-monospace, SFMono-Regular, Consolas, monospace; }}
  .empty {{ padding: 24px; text-align: center; color: var(--green); font-weight: 600; }}
</style>
</head>
<body>
<div class="container">
  <header>
    <h1>Auditoria de Encoding — C++ / Visual Studio 2005</h1>
    <div class="meta-line">Projeto: <code>{esc(meta["project_root"])}</code></div>
    <div class="meta-line">
      Padrão esperado: <strong>{esc(meta["expected_encoding"])}</strong> ·
      Gerado em: {esc(meta["generated_at"])} ·
      Git: {esc(meta["git_root"] or "não detectado / desativado")}
    </div>
  </header>

  <section class="kpis">
    <div class="kpi">
      <div class="kpi-label">Arquivos analisados</div>
      <div class="kpi-val">{meta["scanned_files"]}</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">Arquivos com problema</div>
      <div class="kpi-val">{meta["problem_files"]}</div>
    </div>
    <div class="kpi kpi-red">
      <div class="kpi-label">Encoding diferente + corrompido</div>
      <div class="kpi-val">{cats.get("ENCODING_DIFERENTE_E_CORROMPIDO", 0)}</div>
    </div>
    <div class="kpi kpi-amber">
      <div class="kpi-label">cp1252 com inválidos / mojibake</div>
      <div class="kpi-val">{cats.get("ENCODING_CERTO_COM_CARACTERES_INVALIDOS", 0)}</div>
    </div>
    <div class="kpi kpi-blue">
      <div class="kpi-label">Encoding diferente (íntegro)</div>
      <div class="kpi-val">{cats.get("ENCODING_DIFERENTE", 0)}</div>
    </div>
  </section>

  {commits_section}

  <section class="panel">
    <div class="toolbar">
      <input id="q" type="search" placeholder="Filtrar por caminho, autor, hash do commit ou mensagem...">
      <select id="catFilter">
        <option value="">Todas as categorias</option>
        <option value="ENCODING_DIFERENTE_E_CORROMPIDO">Encoding diferente + corrompido</option>
        <option value="ENCODING_CERTO_COM_CARACTERES_INVALIDOS">cp1252 com caracteres inválidos</option>
        <option value="ENCODING_DIFERENTE">Encoding diferente (íntegro)</option>
      </select>
      <select id="extFilter">
        <option value="">Todas as extensões</option>
        {ext_options}
      </select>
      <button id="expandAll" type="button">Expandir visíveis</button>
      <button id="collapseAll" type="button">Recolher todos</button>
      <button id="clearFilters" type="button">Limpar</button>
      <span id="visibleCount" class="count-label"></span>
    </div>
    <div id="fileList">
      {files_body}
    </div>
  </section>
</div>

<script>
(() => {{
  const q = document.getElementById("q");
  const cat = document.getElementById("catFilter");
  const ext = document.getElementById("extFilter");
  const cards = Array.from(document.querySelectorAll("details.file-card"));
  const counter = document.getElementById("visibleCount");

  function applyFilters() {{
    const term = q.value.trim().toLowerCase();
    const cVal = cat.value;
    const eVal = ext.value;
    let shown = 0;

    for (const card of cards) {{
      const matchCat = !cVal || card.dataset.category === cVal;
      const matchExt = !eVal || card.dataset.ext === eVal;
      const matchText = !term || card.dataset.search.includes(term);
      const visible = matchCat && matchExt && matchText;
      card.style.display = visible ? "" : "none";
      if (visible) shown++;
    }}
    counter.textContent = shown + " de " + cards.length + " arquivos exibidos";
  }}

  q.addEventListener("input", applyFilters);
  cat.addEventListener("change", applyFilters);
  ext.addEventListener("change", applyFilters);

  document.getElementById("expandAll").addEventListener("click", () => {{
    cards.forEach(c => {{ if (c.style.display !== "none") c.open = true; }});
  }});
  document.getElementById("collapseAll").addEventListener("click", () => {{
    cards.forEach(c => c.open = false);
  }});
  document.getElementById("clearFilters").addEventListener("click", () => {{
    q.value = "";
    cat.value = "";
    ext.value = "";
    applyFilters();
  }});
  document.querySelectorAll("tr.commit-row").forEach(row => {{
    row.addEventListener("click", () => {{
      q.value = row.dataset.commit;
      applyFilters();
      document.getElementById("fileList").scrollIntoView({{ behavior: "smooth" }});
    }});
  }});

  applyFilters();
}})();
</script>
</body>
</html>
"""


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Audita encoding Windows-1252 em projetos C++/VS 2005 com rastreio Git e saída HTML + JSON."
    )
    parser.add_argument("path", help="Caminho raiz do projeto")
    parser.add_argument(
        "--html",
        default="relatorio_encoding.html",
        help="Caminho do relatório HTML (padrão: relatorio_encoding.html)",
    )
    parser.add_argument(
        "--json",
        dest="json_out",
        default="relatorio_encoding.json",
        help="Caminho do relatório JSON (padrão: relatorio_encoding.json)",
    )
    parser.add_argument(
        "--ext",
        nargs="+",
        help="Sobrescreve as extensões analisadas (ex: --ext .cpp .h .rc .rc2 .vcproj)",
    )
    parser.add_argument(
        "--all-text",
        action="store_true",
        help="Analisa qualquer arquivo de texto (não apenas a lista padrão de C++/VS 2005)",
    )
    parser.add_argument(
        "--no-git",
        action="store_true",
        help="Desativa a busca de commits no Git",
    )
    parser.add_argument(
        "--max-commits",
        type=int,
        default=80,
        help="Máximo de commits por arquivo inspecionados no histórico (padrão: 80)",
    )

    args = parser.parse_args()
    root = Path(args.path)

    if not root.is_dir():
        print(f"Erro: diretório não encontrado: {root}", file=sys.stderr)
        return 1

    extensions = (
        {e.lower() if e.startswith(".") else f".{e.lower()}" for e in args.ext}
        if args.ext
        else None
    )

    report = scan_project(
        root=root,
        extensions=extensions,
        all_text=args.all_text,
        use_git=not args.no_git,
        max_commits=args.max_commits,
    )

    json_path = Path(args.json_out)
    json_path.parent.mkdir(parents=True, exist_ok=True)
    json_path.write_text(
        json.dumps(report, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )

    html_path = Path(args.html)
    html_path.parent.mkdir(parents=True, exist_ok=True)
    html_path.write_text(render_html(report), encoding="utf-8")

    print(f"JSON salvo em: {json_path.resolve()}")
    print(f"HTML salvo em: {html_path.resolve()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())