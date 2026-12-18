"""Build only the V13 cloud entry and authenticated session view as Worker assets."""
from pathlib import Path
import re
import shutil

repo = Path(__file__).resolve().parents[2]
out = repo / "worker" / "dist"
signin = (repo / "ui" / "login.html").read_text(encoding="utf-8")
# The cloud entry should never invoke the device workspace, Owner UI, or
# local guest-session routes. A guest can still open the loopback V13 page.
signin, count = re.subn(
    r'<a href="#guest" onclick="[^"]+">',
    '<a href="http://127.0.0.1:8000/" title="本機訪客 · Local guest">', signin,
)
assert count == 1
signin = signin.replace("'/workspace'", "'/cloud/workspace'")
assert "'/cloud/workspace'" in signin and "'/workspace'" not in signin
notice = '<aside id="cloudEntryNotice" style="position:fixed;top:20px;left:20px;color:var(--muted)">Cluster Cloud · 雲端帳號與本機帳號分開</aside>'
signin = signin.replace('<main>', notice + '<main>', 1)
assert 'id="cloudEntryNotice"' in signin
# Existing V13 uses localized generic errors for unrecognized codes.
signin = signin.replace("if(page==='register'&&$('pw').value", "if(page==='register'&&new TextEncoder().encode($('pw').value).length<12){warn({error:{code:'PASSWORD_TOO_SHORT',field:'password'}});return}if(page==='register'&&$('pw').value")
signin = signin.replace("async function guestPreview()", "dict.PASSWORD_TOO_SHORT=['密碼至少 12 位元組','Password needs at least 12 bytes','Mot de passe : au moins 12 octets','パスワードは12バイト以上','Contraseña: al menos 12 bytes','पासवर्ड कम से कम 12 बाइट'];\nasync function guestPreview()")
assert not re.search(r"\bowner\.html|/api/v1/commands", signin)
(out / "assets").mkdir(parents=True, exist_ok=True)
(out / "cloud").mkdir(exist_ok=True)
(out / "signin.html").write_text(signin, encoding="utf-8")
shutil.copyfile(repo / "web" / "portal.js", out / "assets" / "portal.js")
shutil.copyfile(repo / "worker" / "ui" / "workspace.html", out / "cloud" / "workspace.html")
shutil.copyfile(repo / "worker" / "ui" / "workspace.js", out / "assets" / "cloud-workspace.js")
