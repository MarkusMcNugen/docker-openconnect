"""Reads the panel's pages for assess.sh: the forms they post, or the pages
they link to.

forms.py forms PAGE...
forms.py links PAGE...

forms prints one line per form that posts: its action, a tab, and its fields
as a urlencoded body without the csrf field. A field sends what the page
gives it: a hidden, text or number input its value, a checked box its value,
a radio group its checked button or else its first, a select its selected
option or else its first, a textarea its text. An empty field gets a value
of its kind, so that the form parses and gets to the check behind it. A form
without an action, one that sends files, and a repeat of a line already
printed are left out.

links prints each address on the panel the pages link to, once, but the
sign-out and the assets.

forms.py routes SOURCE ROUTES

routes builds, for each route ROUTES lists one a line, the form its handler
in ocpanel's SOURCE directory takes: the fields of the struct its Form
extractor names, each required one with a value of its type, so that the
form parses and gets to the role check behind it. A form of pairs or a map
takes any body, and a map or list field what it is given. A path's {name} becomes
scanuser. It prints the action and the body as forms does, and on standard
error each route whose form it cannot build, with the reason, which leaves
the status 1.

forms.py ports SOURCE

ports prints each route of the user portal's router and of the web apps'
one, a line for each method, separated by tabs: portal or apps, the method,
the route as the router has it, and an address on it, with the names
assess.sh lists the stand-in host under in place of the parameters. A route
that takes any method gets a line for GET and one for POST. A route given as
a constant is read from the module it names.
"""

import glob
import os
import re
import sys
from html.parser import HTMLParser
from urllib.parse import urlencode

NUMBERS = {"u8", "u16", "u32", "u64", "usize", "i8", "i16", "i32", "i64", "isize", "f32", "f64"}
# Values that handlers check themselves, returning 400 before the helper's
# role check sees the form, by route and field.
VALUES = {
    "/vacation": {"kind": "vpn", "until": "", "back": "users"},
    "/bans/attacks/lift": {"kind": "vpn", "name": "scanuser"},
    "/bans/attacks/forget": {"kind": "vpn", "name": "scanuser"},
    "/sites/egress": {"on": "on"},
    "/sites/tunnels/add": {"name": "scan", "maker": "other", "address": "192.0.2.125", "networks": "10.61.0.0/24",
                           "starts": "server", "sign_in": "key"},
    "/sites/tunnels/change": {"id": "1", "name": "scan", "maker": "other", "address": "192.0.2.125",
                              "networks": "10.61.0.0/24", "starts": "server", "sign_in": "key"},
    "/sites/tunnels/switch": {"on": "on"},
    "/groups/{name}": {"action": "save"},
    "/groups/{name}/sign-in": {"offered": "yes"},
    "/failover/token": {"kind": "witness"},
    "/users/{name}/settings": {"action": "save"},
    "/users/bulk": {"change": "lock", "user": "scanuser"},
    "/alerts/channels/events": {"id": "1"},
    "/log-streaming/change": {"id": "1"},
    "/identity-providers/directories/decide": {"decision": "refuse"},
    "/identity-providers/directories/save": {"id": "1", "clash": "refuse"},
    "/web-apps/fix": {"app": "echo", "who_kind": "user", "who_name": "scanuser", "choice": "new"},
    "/servers/add": {"name": "scan", "address": "https://scan.example", "token": "ocp_scan", "open_to": "everyone"},
    "/servers/change": {"id": "1", "name": "scan", "address": "https://scan.example", "token": "ocp_scan",
                        "open_to": "everyone"},
    "/servers/groups/add": {"name": "scan"},
    "/servers/groups/change": {"id": "1", "name": "scan"},
    "/servers/end-session": {"server": "0"},
    "/servers/add-user": {"server": "0", "name": "scanadded", "password_choice": "generate"},
    "/servers/change-user": {"server": "0", "name": "scanuser", "change": "lock"},
    "/servers/add-rule": {"server": "0", "shown": "0", "action": "allow", "from": "clients", "to": "anywhere",
                          "service": "any", "when": "always", "place": "end"},
    "/servers/change-rule": {"server": "0", "id": "1", "change": "off"},
    "/servers/copy-rule": {"server": "0", "shown": "0", "id": "1", "place": "end"},
    "/servers/block": {"server": "0", "network": "192.0.2.124", "duration": "1"},
    "/servers/unblock": {"server": "0", "network": "192.0.2.124"},
}

EMPTY = {"number": "1", "email": "scan@example.com", "password": "scan-password-0123456789",
         "url": "https://example.com/", "tel": "1", "date": "2030-01-01", "time": "12:00"}
SKIPPED = ("submit", "button", "image", "reset", "file")
# What stands for a parameter in a route's address: the name of the listing
# its first part leads to, or a value of the parameter's kind.
LISTED = {"ssh": "shell", "vnc": "desk", "rdp": "lab", "files": "team-sftp", "apps": "echo", "open": "named"}
PARAMETERS = {"name": "scan", "id": "scan", "file": "scan.png", "token": "A" * 43, "how": "download",
              "key": "A" * 43, "item": "c2Nhbg", "*name": "scan.css", "*rest": "Users"}


class Page(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.forms = []
        self.links = []
        self.form = None
        self.select = None
        self.textarea = None

    def handle_starttag(self, tag, attrs):
        attr = {name: value if value is not None else "" for name, value in attrs}
        if tag == "a" and attr.get("href", "").startswith("/"):
            self.links.append(attr["href"].split("#")[0])
        elif tag == "form":
            self.form = None
            if attr.get("method", "").lower() == "post" and attr.get("action") \
                    and "multipart" not in attr.get("enctype", ""):
                self.form = {"action": attr["action"], "fields": [], "radios": {}}
                self.forms.append(self.form)
        elif self.form is None:
            return
        elif tag == "option" and self.select is not None:
            value = attr.get("value", "")
            if self.select["first"] is None:
                self.select["first"] = value
            if "selected" in attr:
                self.select["chosen"] = value
        elif not attr.get("name"):
            return
        elif tag == "input":
            self.input(attr)
        elif tag == "select":
            self.select = {"name": attr["name"], "first": None, "chosen": None}
        elif tag == "textarea":
            self.textarea = {"name": attr["name"], "text": ""}

    def input(self, attr):
        name, kind = attr["name"], attr.get("type", "text").lower()
        if kind in SKIPPED:
            return
        if kind == "checkbox":
            if "checked" in attr:
                self.form["fields"].append((name, attr.get("value") or "on"))
        elif kind == "radio":
            if "checked" in attr or name not in self.form["radios"]:
                self.form["radios"][name] = attr.get("value") or "on"
        else:
            self.form["fields"].append((name, attr.get("value") or EMPTY.get(kind, "scan")))

    def handle_data(self, data):
        if self.textarea is not None:
            self.textarea["text"] += data

    def handle_endtag(self, tag):
        if tag == "form":
            self.form = None
        elif tag == "select" and self.select is not None:
            if self.form is not None:
                value = self.select["chosen"] or self.select["first"] or "scan"
                self.form["fields"].append((self.select["name"], value))
            self.select = None
        elif tag == "textarea" and self.textarea is not None:
            if self.form is not None:
                self.form["fields"].append((self.textarea["name"], self.textarea["text"] or "scan"))
            self.textarea = None


def source_texts(source):
    paths = [os.path.join(source, "src", "app.rs")]
    paths += sorted(glob.glob(os.path.join(source, "src", "app", "*.rs")))
    texts = {}
    for path in paths:
        with open(path, encoding="utf-8") as text:
            texts[path] = text.read()
    return texts


def post_handlers(texts):
    """The handler of each route the panel's router takes posts on, by path."""
    app = next(iter(texts.values()))
    router = app[app.index("pub fn router"):]
    router = router[:router.index("\n}\n")]
    return dict(re.findall(r'\.route\(\s*"([^"]+)",\s*(?:get\([^)]*\)\.)?post\(([\w:]+)\)', router))


def found(texts, pattern, first=None):
    """The first match's group, searching the file `first` before the rest,
    since modules may each define a form of the same name."""
    order = ([texts[first]] if first else []) + [text for path, text in texts.items() if path != first]
    for text in order:
        match = re.search(pattern, text, re.S)
        if match:
            return match.group(1)
    return None


def home(texts, handler):
    """The file of the module `handler` names, as log_streaming::remove
    does, or app.rs, the router's own."""
    paths = list(texts)
    if "::" not in handler:
        return paths[0]
    module = handler.split("::")[-2]
    return next((path for path in paths if os.path.basename(path) == f"{module}.rs"), paths[0])


def built(texts, handler, route):
    """The form `handler` takes on `route`, urlencoded without its csrf
    field. Raises ValueError naming what it cannot build."""
    name, place = handler.split("::")[-1], home(texts, handler)
    params = found(texts, r"async fn " + re.escape(name) + r"\((.*?)\)\s*->", place)
    if params is None:
        raise ValueError(f"no handler named {name}")
    if "Multipart" in params or "Json<" in params:
        raise ValueError(f"{name} takes no urlencoded form")
    form = re.search(r"Form<([^>]+>?)>", params)
    if form:
        kind = form.group(1).strip()
    elif "Posted" in params:
        # A form that may bring files, read into the struct the handler names.
        kind = found(texts, r"async fn " + re.escape(name) + r"\(.*?let form: (\w+) = match posted\.form\(\)", place)
        if kind is None:
            raise ValueError(f"{name} reads its form into no struct")
    else:
        return ""
    if kind.startswith(("BTreeMap", "HashMap", "Vec<")):
        return urlencode(VALUES.get(route, {}))
    block = found(texts, r"struct " + re.escape(kind) + r"\s*\{(.*?)\n\}", place)
    if block is None:
        raise ValueError(f"no struct named {kind}")
    pairs = []
    default, rename = False, None
    for line in (line.strip() for line in block.splitlines()):
        if line.startswith("#[serde("):
            default = default or "default" in line
            renamed = re.search(r'rename\s*=\s*"([^"]+)"', line)
            rename = renamed.group(1) if renamed else rename
            continue
        field = re.match(r"(?:pub(?:\([^)]*\))?\s+)?(\w+):\s*(.+?),?$", line)
        if not field or line.startswith("//"):
            continue
        key, kind = rename or field.group(1), field.group(2)
        skip = default or key == "csrf" or kind.startswith(("Option<", "BTreeMap<", "HashMap<", "Vec<"))
        default, rename = False, None
        if skip:
            continue
        if key in VALUES.get(route, {}):
            pairs.append((key, VALUES[route][key]))
        elif kind == "String":
            pairs.append((key, "scan"))
        elif kind in NUMBERS:
            pairs.append((key, "1"))
        elif kind == "bool":
            pairs.append((key, "true"))
        else:
            raise ValueError(f"{name}: the field {key} is a {kind}")
    return urlencode(pairs)


def routes(source, listed):
    texts = source_texts(source)
    handlers = post_handlers(texts)
    failed = 0
    with open(listed, encoding="utf-8") as lines:
        wanted = [line.strip() for line in lines if line.strip()]
    for route in wanted:
        try:
            body = built(texts, handlers[route], route)
        except KeyError:
            failed += 1
            print(f"{route}: the router takes no post there", file=sys.stderr)
            continue
        except ValueError as problem:
            failed += 1
            print(f"{route}: {problem}", file=sys.stderr)
            continue
        print(f"{route.replace('{name}', 'scanuser')}\t{body}")
    return 1 if failed else 0


def constant(source, path):
    """The text of the constant `path` names, as service::CALLBACK_PATH does,
    from the file of its module or one in the module's directory."""
    module, name = path.split("::")[-2:]
    folder = os.path.join(source, "src")
    candidates = [os.path.join(folder, "app", f"{module}.rs"), os.path.join(folder, f"{module}.rs")]
    candidates += sorted(glob.glob(os.path.join(folder, module, "*.rs")))
    for candidate in candidates:
        if not os.path.exists(candidate):
            continue
        with open(candidate, encoding="utf-8") as text:
            match = re.search(r"const " + name + r': &str = "([^"]+)"', text.read())
        if match:
            return match.group(1)
    raise SystemExit(f"no module {module} defines {name}")


def ports(source):
    with open(os.path.join(source, "src", "app.rs"), encoding="utf-8") as text:
        app = text.read()
    for port, function in (("portal", "portal_router"), ("apps", "apps_router")):
        router = app[app.index(f"pub fn {function}"):]
        router = router[:router.index("\n}\n")]
        for entry in router.split(".route(")[1:]:
            route, handlers = (part.strip() for part in entry.split(",", 1))
            route = route.strip('"') if route.startswith('"') else constant(source, route)
            listing = LISTED.get(route.split("/")[1], PARAMETERS["name"])
            address = re.sub(r"\{([^}]+)\}",
                             lambda part: listing if part.group(1) == "name" else PARAMETERS[part.group(1)],
                             route)
            methods = []
            for taken in re.findall(r"\b(get|post|any)\(", handlers):
                methods += ["GET", "POST"] if taken == "any" else [taken.upper()]
            for method in methods:
                print(f"{port}\t{method}\t{route}\t{address}")
    return 0


def main():
    if len(sys.argv) == 4 and sys.argv[1] == "routes":
        return routes(sys.argv[2], sys.argv[3])
    if len(sys.argv) == 3 and sys.argv[1] == "ports":
        return ports(sys.argv[2])
    if len(sys.argv) < 3 or sys.argv[1] not in ("forms", "links"):
        raise SystemExit("usage: forms.py forms|links PAGE... | forms.py routes SOURCE ROUTES | "
                         "forms.py ports SOURCE")
    seen = set()
    for path in sys.argv[2:]:
        page = Page()
        with open(path, encoding="utf-8", errors="replace") as text:
            page.feed(text.read())
        if sys.argv[1] == "links":
            for link in page.links:
                if link not in seen and link != "/logout" and not link.startswith("/assets/"):
                    seen.add(link)
                    print(link)
            continue
        for form in page.forms:
            fields = [(name, value) for name, value in form["fields"] if name != "csrf"]
            fields += sorted(form["radios"].items())
            line = f"{form['action']}\t{urlencode(fields)}"
            if line not in seen:
                seen.add(line)
                print(line)
    return 0


if __name__ == "__main__":
    sys.exit(main())
