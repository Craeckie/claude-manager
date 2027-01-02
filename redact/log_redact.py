#!/usr/bin/env python3
"""
log_redact.py — scrub identifying data from VPN, chat-server and service logs.

Replaces each secret with a stable HMAC-derived placeholder, so a given IP or
key maps to the same token everywhere. Log correlation survives; the values
don't. No dependencies beyond the stdlib.

What is always redacted, whatever produced the log:
  * credentials: vendor API keys and tokens (AWS, GitHub, GitLab, Slack,
    Stripe, Google, Matrix), JWTs, `Authorization:` header values,
    `password=`/`secret=`/`*_token=`/`sid=` values, OAuth/`api_key=` values;
  * identity: emails, sshd/PAM logins, chat user and room ids (Matrix
    `@user:server`, `!room:server`, event ids, `mxc://` media), display names
    next to an email, usernames and display names behind a label (`user=`,
    `"display_name": "..."`; service users such as root stay), `/home/<user>`
    paths, certificate common names (`CN=`), OpenVPN `<user>/<ip>:<port>` peers;
  * network locators: public IPv4/IPv6 addresses, MAC addresses, Wi-Fi SSIDs,
    and every URL (DNS-over-HTTPS providers keep only their host);
  * what was watched or opened: video/music/streaming links without a
    scheme and labelled media ids (`videoId`, `list=PL…`, `spotify:track:`),
    and the id in a share, invite, session or archive path (`/s/<id>`);
  * VPN identity: WireGuard and Tailscale/Headscale keys, Tailscale auth
    keys, stable node ids and logins, ZeroTier node and network ids, log ids;
  * Zulip specifics: the realm in requesters, push tokens, upload and
    invitation paths, and the literals of a Postgres STATEMENT:/DETAIL: entry.

What is kept by default, since it carries nothing outside the network it came
from: RFC1918/link-local/ULA addresses, the CGNAT range VPNs such as Tailscale
use (100.64.0.0/10, fd7a:115c:a1e0::/48), `*.ts.net` names and device names.
Pass --redact-private/--redact-tailscale-ips/--redact-tailnet/--redact-names
to scrub those too. A server's own hostnames are in no rule: pass them with
--hosts, and any other word of your own (a name, a street, a codename) with
--terms-file (one whole word or phrase per line, any case; suffixes,
umlaut spellings, joined phrases and URL/JSON/HTML encodings match too) or --patterns-file
(one regular expression per line); both become [TERM-...] and win over the rules.

JSON-lines exports are decoded, scrubbed value by value and re-encoded, so
they stay valid JSON: VictoriaLogs (`_msg`), Loki `logcli --output=jsonl`
(`line`), Docker's json-file driver and Synapse's JSON logs (`log`), and
`journalctl -o json` (`MESSAGE`; its machine and boot ids are tokenised).
A multi-line SQL statement is only covered on its first line.

    journalctl -u sshd | log_redact.py > clean.log
    Get-Content wireguard.log | py log_redact.py > clean.log
    log_redact.py --salt-file .redact-salt --hosts nas,thinkpad *.log

The salt is random per run unless --salt-file is given. Reuse the salt file to
keep placeholders consistent across several files or several days of logs; keep
it secret, since it is the only thing preventing a dictionary attack on the
placeholders (the IPv4 space is trivially enumerable otherwise).
"""

from __future__ import annotations

import argparse
import hmac
import html
import ipaddress
import json
import os
import re
import sys
from collections import Counter
from hashlib import blake2b
from pathlib import Path
from urllib.parse import unquote, urlsplit

# --------------------------------------------------------------------------
# Values that carry no information about the operator and stay readable.
# --------------------------------------------------------------------------

KEEP_EXACT = {
    "0.0.0.0", "255.255.255.255", "127.0.0.1",
    "::", "::1", "8.8.8.8", "8.8.4.4", "1.1.1.1", "9.9.9.9",
}
KEEP_NETS = [
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("224.0.0.0/4"),      # multicast
    ipaddress.ip_network("192.0.2.0/24"),     # TEST-NET-1
    ipaddress.ip_network("198.51.100.0/24"),  # TEST-NET-2
    ipaddress.ip_network("203.0.113.0/24"),   # TEST-NET-3
    ipaddress.ip_network("ff00::/8"),
]
PRIVATE_NETS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("fc00::/7"),
]
TAILSCALE_NETS = [
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("fd7a:115c:a1e0::/48"),
]

# --------------------------------------------------------------------------
# Patterns. Order matters: the first alternative that matches at a position
# wins, so specific rules precede general ones. Everything is applied in a
# single pass, so placeholders are never re-scanned.
# --------------------------------------------------------------------------

EMAIL = r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"
# A display name, quoted ("Doe, John") or bare, followed by its " <".
DISPNAME_BODY = (r'(?:"(?P<dnameq>[^"\n]{1,128})"'
                 r"|(?P<dnameu>[^\s'\"<>\[\](),:][^'\"<>\[\](),:\n]{0,127}?)) ")

# Video, music and streaming hosts whose links say what was watched or heard;
# a host matches exactly or as a subdomain (m., music., www., open., player.).
MEDIA_HOSTS = (
    "youtube.com", "youtube-nocookie.com", "youtu.be", "vimeo.com", "dailymotion.com",
    "dai.ly", "twitch.tv", "soundcloud.com", "spotify.com",
)

# --- Matrix ids ------------------------------------------------------------------
# A sigil and ":" can be percent-encoded, also twice (a URL inside a query string).
_MX_COLON = r"(?::|%(?:25)?3[Aa])"
# A host name label; unicode letters for IDNs.
_MX_LABEL = r"(?:[^\W_]|-)+"
_MX_SERVER = (
    r"(?:\[[0-9A-Fa-f:.]+\]"                                    # [IPv6]
    r"|(?:\d{1,3}\.){3}\d{1,3}(?!\.?\d)"                          # IPv4
    rf"|(?:{_MX_LABEL}\.)+(?:(?i:xn)--[A-Za-z0-9-]+|[^\W\d_]{{2,}})(?![^\W_]|-[^\W\d_])"
    # A single label ("synapse", or a name cut off by a truncated line): only for
    # "@" ids without a "/", two characters or more on both sides (binary noise is
    # full of "@a:b"), and never a number or the start of "18.1.0".
    r"|(?(mxat)(?(mxslash)(?!)|(?(mxone)(?!)|(?=[\d-]*[^\W\d_])(?:[^\W_]|-)+[^\W_](?!\.\d)))|(?!)))"
)
# Before a sigil: not the middle of a word (git@host:path, image@sha256:...), except
# after an escaped newline or tab, or after a %XX escape.
_MX_BEFORE = r"(?:(?<![\w%])|(?<=\\[nrt])|(?<=%[0-9A-Fa-f]{2}))"
# An opaque id without a server (room ids from room version 12, event ids).
_MX_OPAQUE = r"[A-Za-z0-9_-]{43}(?![A-Za-z0-9_+=-])"
# Kotlin's use-site targets ("@get:Rule") look like a single-label id.
_NOT_ANNOTATION = r"(?!@(?:file|field|property|get|set|receiver|param|setparam|delegate):[A-Z])"

# --- Names behind a label --------------------------------------------------------
_NAME_LABELS = r"display_?name|full_?name|nick_?name"
_USER_LABELS = r"user_?name|remote_?user|ruser|user|login|sender|localpart"
_NAME_LABEL_RE = re.compile(rf"(?i)(?:{_NAME_LABELS})")
_LABEL_KEY_RE = re.compile(rf"(?i)(?:{_NAME_LABELS}|{_USER_LABELS})")
# A value another rule owns as a whole: an email address, a Matrix id.
_OWN_RULE = (rf"(?:{EMAIL}|[A-Za-z0-9._+-]+%40[A-Za-z0-9.-]+\.[A-Za-z]{{2,}}"
             r"|[@!#][\w.=+/-]+:[\w\[-][^\s\"'\\]*)")
_PLACEHOLDER = r"\[[A-Z0-9]+-[0-9a-f]+\]"
# Service accounts and words that are no name; compared lower-cased.
KEEP_USERNAMES = frozenset("""
    root admin administrator daemon bin sys sync nobody nogroup anonymous guest system
    www www-data nginx apache httpd caddy traefik redis postgres postgresql mysql mariadb
    mongodb sshd messagebus syslog systemd git gitea gitlab synapse zulip authentik
    akadmin keycloak authelia prometheus grafana node app appuser runner builder ubuntu debian alpine
    python gradle vscode user
    none null nil undefined unknown true false yes no ok success successful failed
    failure error invalid required optional enabled disabled
    link code inheritdoc
""".split())
_KEEP_USERNAME_RE = re.compile(
    r"ak-outpost-.*|u\d+(?:_[ai]\d+)?|systemd-[\w-]+|_[\w-]+"   # outposts, Android and system uids
    r"|(?:com|org|net|io|android)(?:\.\w+){2,}"                  # a package or class name
    r"|%\w|\$\{?\w+\}?|<[^>]*>|\{\w*\}"                          # a format placeholder
)


def keep_username(value: str) -> bool:
    """True when a labelled value is a service account or no name at all."""
    text = value.strip().lstrip("@").lower()
    if len(text) < 2 or text in KEEP_USERNAMES or _KEEP_USERNAME_RE.fullmatch(text):
        return True
    # No letters, or a timestamp.
    return not any(c.isalpha() for c in text) or bool(re.match(r"\d{4}-\d\d-\d\d", text))


_OWN_RULE_RE = re.compile(_OWN_RULE)


def is_labelled_name(value: str) -> bool:
    """True when a whole JSON field value is a name to replace: not a service user,
    not something another rule takes (an address, a Matrix id), not already done."""
    return not (keep_username(value) or _OWN_RULE_RE.fullmatch(value)
                or re.fullmatch(rf"@?{_PLACEHOLDER}", value))


def label_key(key: str) -> re.Match[str] | None:
    """Whether a JSON field holds a user or display name ("user", "event.username")."""
    return _LABEL_KEY_RE.fullmatch(key.rsplit(".", 1)[-1])


RULES: list[tuple[str, str]] = [
    # Auth material — redact unconditionally, these are live credentials.
    ("oauth", r"(?i)\b(?:client_secret|access_token|id_token|bearer|api_key)[=:\s\"']+[A-Za-z0-9._~+/-]{16,}={0,2}"),
    # Vendor credentials, recognisable by their own prefixes: AWS access key
    # ids, GitHub, GitLab, Slack, Stripe and Google API tokens, Synapse access
    # tokens, and JWTs (three base64url parts, the first two JSON objects).
    ("secret", r"\b(?:(?:AKIA|ASIA)[0-9A-Z]{16}"
               r"|gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255}"
               r"|glpat-[A-Za-z0-9_-]{20,}"
               r"|xox[abposr]-[A-Za-z0-9-]{10,}"
               r"|[rs]k_(?:live|test)_[A-Za-z0-9]{16,}"
               r"|AIza[0-9A-Za-z_-]{35}"
               r"|syt_[A-Za-z0-9_-]{20,}"
               r"|eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})(?![\w-])"),
    # Tailscale/Headscale auth keys, and the login URL that registers a node.
    ("authkey", r"tskey-(?:auth|api|client|scim|reusable)-[A-Za-z0-9_-]+"),
    ("authurl", r"https://login\.tailscale\.com/(?:a|admin/machines/new-linux)/[0-9a-zA-Z]+"),
    # An Authorization header's credentials, whatever the scheme: Basic is
    # user:password in plain base64. The header name and scheme stay.
    ("authheader", r"(?i)\b(?P<ahkeep>(?:proxy-)?authorization\\?[\"']?\s*[:=]\s*\\?[\"']?"
                   r"(?:basic|bearer|token|digest|negotiate)\s+)(?P<ahval>[A-Za-z0-9._~+/=-]{4,})"),
    # key=value / key: value credentials in config dumps, env listings and
    # query strings. A bare "token" is left out: Zulip's push rules own it.
    # The key may carry a prefix (registration_shared_secret, SMTP_PASSWORD):
    # no \b there, since "_" is a word character.
    ("password", r"(?i)(?<![A-Za-z0-9])(?P<pwkeep>(?:password|passwd|pwd|secret|auth_token|refresh_token"
                 r"|resume_token|private_token|secret_key|access_key)\\?[\"']?\s*[=:]\s*\\?[\"']?)"
                 r"(?P<pwval>[^\s\"'\\&,;\[\]{}()<>]{4,})"),
    # A session id under the key "sid", alone or as a suffix (connect.sid): JSON,
    # query string, cookie, or an XML element. Whoever holds it is logged in.
    # Eight characters or more, so a short numeric sid (an IDS rule's) stays.
    ("sid", r"(?i)(?<![A-Za-z0-9])(?P<sidkeep>sid(?:\\?[\"']?\s?(?:[=:]|%3D)\s*\\?[\"']?|>))"
            r"(?P<sidval>[A-Za-z0-9._~%+/-]{8,}={0,2})"),

    # Zulip (idea #488). The realm (organisation subdomain) in a requester
    # "<user id>@<realm>" / "unauth@<realm>", in "subdomain=<realm>;" and in
    # send_email's "... email to [...] in <realm>". "root" is kept.
    ("zrequester", r"(?<![^\s(=])(?:\d+|unauth)@(?P<zrealm>[A-Za-z0-9][A-Za-z0-9-]*)(?![\w.@-])"
                   r"|\bsubdomain=(?P<zsub>[A-Za-z0-9][A-Za-z0-9-]*)(?=;)"
                   r"|(?<=\] in )(?P<zin>[A-Za-z0-9][A-Za-z0-9-]*)(?![\w.-])"),
    # The login in an "Authentication attempt" line; not always an email (LDAP).
    ("zusername", r"\busername=(?P<zuval>[^;\s\"']+)(?=;)"),
    # A name behind a label: key=value, key: 'value' or JSON, also JSON-escaped.
    # A quoted value goes whole, an unquoted one is one word. ":" needs quotes, or
    # free text ("user: not found") would match. "{@name}" is Synapse's requester.
    ("username", r"(?i)(?<![A-Za-z0-9_.])(?P<unkeep>(?P<unlabel>" + _NAME_LABELS + "|" + _USER_LABELS + r")"
                 r"(?:\\?[\"']?\s*[:=]\s*\\?(?P<unq>[\"'])|\s*=\s*))"
                 r"(?!" + _PLACEHOLDER + r"|@" + _PLACEHOLDER + r")"
                 r"(?P<unval>(?(unq)"
                 r"(?!" + _OWN_RULE + r"\\?(?P=unq))"
                 r"(?:(?!\\?(?P=unq))[^\\\n]|\\(?!(?P=unq))[^\n]){1,128}(?=\\?(?P=unq))"
                 r"|(?!" + _OWN_RULE + r")@?\w[\w.@+-]*(?:\\(?![nrt])\w[\w.-]*)?(?![\w.@+-]*(?:[{\[]|\(\)))))"
                 r"|(?<=\{@)(?P<unreq>[A-Za-z_][\w.=+-]*)(?=\})"),
    # Mobile push: an FCM registration token anywhere, a 64-hex APNs token
    # after "device "/"token " or quoted, a repr'd dict's 'token' value.
    ("pushtoken", r"\b[A-Za-z0-9_-]{8,}:APA91b[A-Za-z0-9_-]{20,}"
                  r"|(?:(?<=device )|(?<=token )|(?<='))[0-9A-Fa-f]{64}\b"
                  r"|(?<='token': ')[^'\s]{8,}(?=')"),
    # The bouncer registration's server/user/realm UUIDs, and "remote user <uuid>:".
    ("uuid", r"(?:(?<=_uuid': ')|(?<=remote user ))"
             r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"),
    # The display name in "Name <email>"; the email is left to its own rule.
    ("dispname", r"(?:(?<=[\['\"(])|(?<=, )|(?<=: ))" + DISPNAME_BODY
                 + r"(?=<" + EMAIL + r">)"),
    # An upload's random segment and filename; /user_uploads/temporary/ is a
    # signed link. The realm id and the route stay readable.
    ("uploadpath", r"(?P<upkeep>/user_uploads/(?:(?:thumbnail|download)/)?(?:\d+|temporary)/)"
                   r"(?P<upval>[^\s\"'?#<>\]\)]+)"),
    # Capability URLs: invite, confirmation, password-reset and login tokens.
    ("cappath", r"(?P<capkeep>/(?:join|accounts/do_confirm|accounts/confirm_new_email"
                r"|accounts/login/subdomain|accounts/password/reset/[A-Za-z0-9_-]+"
                r"|accounts/unsubscribe/[a-z_]+)/)(?P<capval>[A-Za-z0-9_.:=-]+)"),

    # Tailnet login: the `self:`/`Persist{...}` lines' "u=<login>@<provider>"
    # and the unrelated "active login: <login>@<provider>" line (found only
    # by running this over real data -- the plan that added this rule only
    # knew about the "u=" form). Any URL -- most often a DNS-over-HTTPS
    # resolver embedding a provider profile id and device id in its
    # path/query -- follows.
    ("login", r'(?<!\w)(?P<loginprefix>u=\\?"?|active login: )'
              r"(?P<loginval>[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+)"),
    # The optional bracketed alternative matches a literal IPv6 host
    # (magicsock/derp endpoint URLs use these) with its own closing "]" so it
    # can never leave the match holding an unbalanced bracket -- the tail
    # still stops at the next one, which is always the surrounding text's
    # (a log line wrapping the URL in "[...]", or a JSON/array bracket).
    ("url", r"https?://(?:\[[0-9A-Fa-f:]+\])?[^\s\"'\]\)>]*"),
    # A video/music/streaming link without a scheme (a player's logcat, a
    # share intent, a JSON dump): host from MEDIA_HOSTS, exactly or as a
    # subdomain, plus a path. One token for the whole link; with a scheme the
    # url rule above has it first.
    ("medialink", r"(?i)(?<![\w.-])(?:[a-z0-9-]+\.)*(?:" + "|".join(re.escape(h) for h in MEDIA_HOSTS)
                  + r")[/?][^\s\"'\]\)>]+"),
    # A media id behind a label: JSON / key=value video, playlist, channel and
    # browse ids, a playlist's list= value, a Spotify URI. The label stays.
    ("mediaid", r"(?i)(?<![A-Za-z0-9])(?P<mikeep>(?:video|playlist|channel|browse)_?id\\?[\"']?\s*[=:]\s*\\?[\"']?)"
                r"(?P<mival>[A-Za-z0-9_-]{6,})"
                r"|(?<![\w-])(?P<mlkeep>list=)(?P<mlval>(?:PL|UU|LL|RD|OL|FL)[A-Za-z0-9_-]{10,})"
                r"|(?<![\w-])(?P<mskeep>spotify:(?:track|album|playlist|episode|artist|show):)"
                r"(?P<msval>[A-Za-z0-9]{16,})"),
    # Share and session links whose id alone opens the thing: short share and
    # invite links (Nextcloud's /s/, /index.php/s/), session viewers and their
    # APIs, lecture/meeting archives. Also path-only, as an access log prints
    # it. The route stays; the id (8+ characters, at least one digit or capital,
    # so /share/settings stays) becomes one token whatever the route.
    ("sessionpath", r"(?P<spkeep>/(?:s|share|invite|ws/view|sessions|present|archivesession|archive"
                    r"|archivemedia|archive_messages)/)"
                    r"(?P<spval>(?=[A-Za-z0-9_=+%-]*[0-9A-Z])(?:[A-Za-z0-9_=+-]|%[0-9A-Fa-f]{2}){8,})"
                    r"(?![A-Za-z0-9_=+%-])"),

    # Bare stable node ID, as printed in "metrics: exit_node=..." and
    # "stableid=\"...\"" (the "nodeid:" rule below only catches the
    # "nodeid:<id>" label form, not these).
    ("stableid", r"\b[A-Za-z0-9]{6,}CNTRL\b"),

    # Wi-Fi SSID, from an `adb shell dumpsys wifi` dump: WifiInfo/ScanResult's
    # quoted or unquoted `SSID: ...` field, and a WifiConfiguration configKey
    # ("<ssid>"WPA_PSK). "<unknown ssid>" and an empty SSID are left alone.
    ("ssid", r'\bSSID: "(?P<ssidq>[^"]*)"'
             r'|\bSSID: (?P<ssidu>[^,\n]+?), BSSID:'
             r'|"(?P<ssidk>[^"]+)"(?=WPA_PSK|WPA_EAP|SAE|OWE|NONE|WEP\b)'),

    # Keys and stable node identity.
    ("key", r"(?i)\b(?:node|disco|machine|wg|m|nl|k|tka)key:[0-9a-f]{32,64}\b"),
    ("key2", r"(?i)\bd:[0-9a-f]{16,64}\b"),  # truncated disco key in magicsock lines
    ("keyb64", r"\b[A-Za-z0-9+/]{43}=(?![A-Za-z0-9+/=])"),
    ("nodeid", r"(?i)\bnodeid:[0-9a-zA-Z]+\b"),
    ("logid", r"(?i)\b(?:log ?id|collection|privateid|publicid)[=:\s\"']+[0-9a-f]{32,64}\b"),
    # ZeroTier: a node's 10-hex address and a network's 16-hex id where
    # zerotier-cli and its JSON print them, and the zt<hash> interface name.
    ("ztid", r"(?:(?<=200 info )|(?<=200 listpeers )|(?<=200 listnetworks )|(?<=\bjoin )"
             r"|(?<=\bleave )|(?<=\"nwid\": \")|(?<=\"nwid\":\")|(?<=\"address\": \")"
             r"|(?<=\"address\":\"))(?:[0-9a-f]{16}|[0-9a-f]{10})(?![\w])"
             r"|(?<![\w])zt[0-9a-z]{8}(?![\w])"),
    # "user bugreport: BUG-<publicLogID>-<timestamp>-<random>" embeds the
    # node's public log ID with no "log id:"-style label in front of it.
    ("bugmarker", r"\bBUG-(?P<bugid>[0-9a-f]{64})-\d{14}-[0-9a-f]{16}\b"),

    # Identity.
    # Matrix ids: @user:server, !room:server and #alias:server, also percent-encoded
    # the way an access log prints them in a path.
    ("mxid", _MX_BEFORE + _NOT_ANNOTATION + r"(?P<mxsig>(?P<mxat>@|%(?:25)?40)|[!#]|%(?:25)?2[13])"
             r"(?:(?=(?P<mxone>[^:%](?::|%(?:25)?3[Aa])))|(?![^:%](?::|%(?:25)?3[Aa])))"
             r"(?P<mxlocal>(?:[\w.=+-]|(?P<mxslash>/|%(?:25)?2[Ff])|%(?:25)?[89A-Fa-f][0-9A-Fa-f])+)"
             r"(?P<mxsep>" + _MX_COLON + r")(?P<mxserver>" + _MX_SERVER + r")"
             r"(?P<mxport>" + _MX_COLON + r"\d+)?"),
    # What else points at a Matrix account: media (mxc:// and the download paths),
    # event ids, and room ids that carry no server.
    ("mxref", r"mxc://(?P<mcserver>[^/\s\"'<>\[\]\\]+)/(?P<mcmedia>[A-Za-z0-9_=-]+)"
              r"|(?P<mdkeep>/_matrix/(?:media/(?:v1|v3|r0)|client/v1/media)/(?:download|thumbnail)/)"
              r"(?P<mdserver>[A-Za-z0-9._:-]+)/(?P<mdmedia>[A-Za-z0-9_=-]+)"
              r"|(?<![\w$])(?P<evsig>\$|%(?:25)?24)(?:(?P<evid>" + _MX_OPAQUE + r")"
              r"|(?P<evold>[A-Za-z0-9]{10,})(?P<evsep>" + _MX_COLON + r")"
              r"(?P<evserver>(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}))"
              r"|" + _MX_BEFORE + r"(?P<rmsig>!|%(?:25)?21)(?P<rmid>" + _MX_OPAQUE + r")(?!" + _MX_COLON + r"\w)"),
    # An X.509 subject's common name (OpenVPN's VERIFY lines, TLS errors), and
    # an OpenVPN server's "<common name>/<ip>:<port>" peer prefix: one token
    # kind, so a client correlates across both.
    ("certcn", r"(?<![\w])CN=(?P<cnval>[^,/\s\"'\]]+)"),
    ("ovpnpeer", r"(?:(?<=\s)|^)(?P<ovval>[A-Za-z0-9_.@-]+)"
                 r"(?=/(?:\d{1,3}\.){3}\d{1,3}:\d+(?!\d))"),
    # The login in sshd's and PAM's auth lines.
    ("sshuser", r"(?:(?<=Accepted publickey for )|(?<=Accepted password for )"
                r"|(?<=Accepted keyboard-interactive/pam for )|(?<=Failed password for )"
                r"|(?<=Failed publickey for )|(?<=invalid user )|(?<=Invalid user )"
                r"|(?<=for user ))(?!invalid user )[A-Za-z0-9._@-]+"),
    # "%40" is the "@" of an email in a URL query string.
    ("email", r"\b[A-Za-z0-9._%+-]+(?:@|%40)[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    ("tailnet", r"\b(?:[A-Za-z0-9][A-Za-z0-9-]*\.)+ts\.net\b"),
    ("userpath", r"(?i)[A-Z]:\\Users\\[^\\\s\"'<>|]+"),
    ("unixpath", r"/(?:home|Users)/[^/\s\"'<>|:]+"),

    # Network locators.
    ("mac", r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b"),
    # Every RFC 4291 form, spelled out. A single "(?:h:){1,7}(?::|:?h)" misses
    # any address with groups after the "::" — fd7a:115c:a1e0::a401:333a, the
    # exact shape tailscaled prints for peers — and misses it silently.
    # False positives (a bare "1:2:3") cost nothing: _ip() hands anything
    # ipaddress rejects straight back unredacted.
    ("ipv6", r"(?<![\w:.])(?:"
             r"(?:(?:[0-9A-Fa-f]{1,4}:){1,6}|::(?:[Ff]{4}:)?)"
             r"(?::[0-9A-Fa-f]{1,4})*:?(?:\d{1,3}\.){3}\d{1,3}"  # v4-mapped
             r"|(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}"
             r"|(?:[0-9A-Fa-f]{1,4}:){1,7}:"
             r"|(?:[0-9A-Fa-f]{1,4}:){1,6}:[0-9A-Fa-f]{1,4}"
             r"|(?:[0-9A-Fa-f]{1,4}:){1,5}(?::[0-9A-Fa-f]{1,4}){1,2}"
             r"|(?:[0-9A-Fa-f]{1,4}:){1,4}(?::[0-9A-Fa-f]{1,4}){1,3}"
             r"|(?:[0-9A-Fa-f]{1,4}:){1,3}(?::[0-9A-Fa-f]{1,4}){1,4}"
             r"|(?:[0-9A-Fa-f]{1,4}:){1,2}(?::[0-9A-Fa-f]{1,4}){1,5}"
             r"|[0-9A-Fa-f]{1,4}:(?::[0-9A-Fa-f]{1,4}){1,6}"
             r"|:(?::[0-9A-Fa-f]{1,4}){1,7}"
             r"|::"
             r")(?:%[0-9A-Za-z._-]+)?(?![\w:])"),
    # A trailing "-" is only allowed through when it introduces another
    # dotted quad (range notation, "10.0.0.0-10.255.255.255"); a "-" before
    # a non-address suffix ("1.86.0.1-beta") still blocks the match, or a
    # 4-part version string next to a hyphenated id would get swallowed.
    ("ipv4", r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])(?!-(?!\d{1,3}\.))"),

    # Truncated key prefixes tailscaled prints as [aBcDe] when naming peers.
    ("shortkey", r"(?<![\w])\[[A-Za-z0-9+/]{5}\](?![\w])"),
]

# Group names must be unique in the combined pattern; several map to one kind.
GROUP_KIND = {
    "key2": "key",
    "ssidq": "ssid", "ssidu": "ssid", "ssidk": "ssid",
    "loginprefix": "login", "loginval": "login",
    "zrealm": "zrequester", "zsub": "zrequester", "zin": "zrequester",
    "zuval": "zusername", "dnameq": "dispname", "dnameu": "dispname",
    "upkeep": "uploadpath", "upval": "uploadpath",
    "capkeep": "cappath", "capval": "cappath",
    "ahkeep": "authheader", "ahval": "authheader",
    "pwkeep": "password", "pwval": "password",
    "sidkeep": "sid", "sidval": "sid",
    "cnval": "certcn", "ovval": "ovpnpeer",
    "mikeep": "mediaid", "mival": "mediaid", "mlkeep": "mediaid", "mlval": "mediaid",
    "mskeep": "mediaid", "msval": "mediaid",
    "spkeep": "sessionpath", "spval": "sessionpath",
}
# A password= value that is a flag or a mask, not a secret.
PASSWORD_KEEP = {"true", "false", "null", "none", "hidden", "(hidden)", "redacted", "****", "*****"}
KEEP_REALMS = ("root",)

# The Zulip rules above cost as much as all the others together, so they only
# join the pattern for a line holding one of these. Each rule needs one of
# them to match at all; keep the two lists in step.
ZULIP_RULES = {"zrequester", "zusername", "pushtoken", "uuid", "dispname",
               "uploadpath", "cappath"}
ZULIP_TRIGGERS = ("@", "subdomain=", "] in ", "username=", "APA91b", "device ", "token ", "'",
                  "_uuid': '", "remote user ", "/user_uploads/", "/join/", "/accounts/")

# The same gate for every other rule that only fits one kind of log: each costs
# throughput on every line it is tried against, and together they doubled the
# time a plain daemon log took. A gate opens when its line holds one of its
# triggers -- a substring of the *lowercased* line, or a regex searched in the
# line as is. A gate only ever saves work: every rule needs one of its
# triggers to match at all, so keep each rule and its triggers in step.
RULE_GATES: dict[str, tuple[frozenset[str], tuple]] = {
    "zulip": (frozenset(ZULIP_RULES), tuple(t.lower() for t in ZULIP_TRIGGERS)),
    "secret": (frozenset({"secret"}), ("akia", "asia", "ghp_", "gho_", "ghu_", "ghs_", "ghr_",
                                       "github_pat_", "glpat-", "xox", "k_live_", "k_test_",
                                       "aiza", "syt_", "eyj")),
    "authheader": (frozenset({"authheader"}), ("authorization",)),
    "password": (frozenset({"password"}), ("passw", "pwd", "secret", "_token", "_key")),
    "sid": (frozenset({"sid"}), ("sid=", "sid:", "sid%3d", "sid>", "sid\"", "sid'", "sid\\",
                                 "sid =", "sid :", "sid %3d")),
    "mxid": (frozenset({"mxid"}), ("@", "!", "#", "%21", "%23", "%40", "%2521", "%2523", "%2540")),
    "mxref": (frozenset({"mxref"}), ("mxc:", "/_matrix/", "$", "!", "%21", "%24", "%2521", "%2524")),
    "username": (frozenset({"username"}), ("user", "login", "sender", "localpart", "displayname",
                                           "display_name", "fullname", "full_name", "nickname",
                                           "nick_name", "{@")),
    "certcn": (frozenset({"certcn"}), ("cn=",)),
    "ovpnpeer": (frozenset({"ovpnpeer"}), (re.compile(r"/(?:\d{1,3}\.){3}\d{1,3}:\d"),)),
    "sshuser": (frozenset({"sshuser"}), ("accepted ", "failed p", "invalid user ", "for user ")),
    "ztid": (frozenset({"ztid"}), ("200 ", "join ", "leave ", "nwid", '"address"', "zt")),
    "medialink": (frozenset({"medialink"}), ("youtu", "vimeo", "dailymotion", "dai.ly", "twitch",
                                             "soundcloud", "spotify")),
    "mediaid": (frozenset({"mediaid"}), ("videoid", "video_id", "playlistid", "playlist_id",
                                         "channelid", "channel_id", "browseid", "browse_id",
                                         "list=", "spotify:")),
    "sessionpath": (frozenset({"sessionpath"}), ("/s/", "/share/", "/invite/", "/ws/view/",
                                                 "/sessions/", "/archive", "/present/")),
}
GATED_RULES = frozenset().union(*(rules for rules, _ in RULE_GATES.values()))
# Most lines open no gate at all; one scan for any trigger settles that.
_ANY_TRIGGER = re.compile("|".join(
    re.escape(t) if isinstance(t, str) else t.pattern
    for _, triggers in RULE_GATES.values() for t in triggers
))

# Postgres: after one of these markers the rest of the entry is SQL whose
# literals psycopg interpolated client-side (message content, names), or a
# DETAIL's key/row values. A lookbehind can't anchor that, so scrub() splits
# the entry at the marker instead.
SQL_MARKER = re.compile(r"\b(?:STATEMENT|DETAIL):|\bstatement:|\bexecute [^\s:]+:")
SQL_LITERAL = r"'(?P<sqllit>(?:[^']|'')*)(?P<sqlend>'|$)"
SQL_VALUES = (r"(?<=\)=\()(?P<sqlkey>[^\n]*?)(?=\)(?: already exists| is not present"
              r"| is still referenced|\.|$))"
              r"|(?<=Failing row contains \()(?P<sqlrow>[^\n]*)(?=\))")
SQL_PART = re.compile(f"{SQL_LITERAL}|{SQL_VALUES}", re.M)


# JSON-lines exports whose rows are decoded and scrubbed value by value, keyed
# by the field that holds the message: VictoriaLogs (`_msg`), Loki's `logcli
# --output=jsonl` (`line`), Docker's json-file driver and Synapse (`log`),
# `journalctl -o json` (`MESSAGE`). A logtail row (`text`) is not one of them
# and stays on the text rules.
JSON_MSG_KEYS = ("_msg", "line", "log", "MESSAGE")
# Fields that are a host's or a boot's identity wherever they appear in such a
# row (journald's): the whole value becomes one token.
JSON_ID_FIELDS = {
    "_MACHINE_ID": "machineid", "_BOOT_ID": "bootid", "__CURSOR": "cursor",
    "_STREAM_ID": "streamid", "INVOCATION_ID": "invocation",
    "_SYSTEMD_INVOCATION_ID": "invocation",
}


def json_row(line: str) -> dict | None:
    """A JSON-lines row (one object with a JSON_MSG_KEYS field), else None.
    Its values are scrubbed decoded, so escaping can't hide or break a match."""
    if not line.lstrip().startswith("{") or not any(f'"{k}"' in line for k in JSON_MSG_KEYS):
        return None
    try:
        row = json.loads(line)
    except ValueError:
        return None
    if isinstance(row, dict) and any(k in row for k in JSON_MSG_KEYS):
        return row
    return None

# Hosts that only ever appear in a diagnostic context: keep them fully
# readable, since they carry nothing an attacker couldn't already look up.
URL_KEEP_HOST_AND_PATH = ("tailscale.com", "tailscale.io")
URL_KEEP_HOST_ONLY = {
    "adblock.dns.mullvad.net", "base.dns.mullvad.net", "cloudflare-dns.com",
    "d.adguard-dns.com", "dns.adguard-dns.com", "dns.controld.com", "dns.google",
    "dns.mullvad.net", "dns.nextdns.io", "dns.quad9.net", "doh.opendns.com",
    "freedns.controld.com",
}
_SSID_SKIP = ("", "<unknown ssid>")

# Profile "build" (a package-manager / image-build run): public package
# sources stay readable so a failed fetch can be told from a good one. A host
# matches exactly or as a subdomain (`de.archive.ubuntu.com`). Anything not
# listed, and any URL carrying credentials, is still tokenised.
PROFILES = ("default", "build")
BUILD_KEEP_URL_HOSTS = (
    "deb.debian.org", "security.debian.org", "ftp.debian.org", "archive.ubuntu.com",
    "security.ubuntu.com", "ports.ubuntu.com", "dl-cdn.alpinelinux.org",
    "deb.nodesource.com", "pypi.org", "files.pythonhosted.org", "registry.npmjs.org",
    "registry.yarnpkg.com", "rubygems.org", "registry-1.docker.io", "auth.docker.io",
    "production.cloudflare.docker.com", "ghcr.io", "github.com", "codeload.github.com",
    "objects.githubusercontent.com", "raw.githubusercontent.com", "proxy.golang.org",
    "sum.golang.org", "repo.maven.apache.org", "repo1.maven.org", "plugins.gradle.org",
    "services.gradle.org", "crates.io", "static.crates.io", "index.crates.io",
    "ts.net",
)
# Users baked into public images; /home/<one of these> says nothing about the
# operator. Any other name is still tokenised.
BUILD_KEEP_UNIX_USERS = frozenset({
    "node", "app", "appuser", "runner", "builder", "www-data", "nobody", "root",
    "ubuntu", "debian", "alpine", "python", "gradle", "vscode",
})
# Markers of a package-manager / image-build log, looked for in its first lines.
BUILD_LOG_MARKERS = re.compile(
    r"^#\d+ \[[^\]]*(?:stage|internal|\d+/\d+)[^\]]*\]|\bGet:\d+ https?://"
    r"|^Step \d+/\d+ : "
)


def looks_like_build_log(head: str) -> bool:
    """True when the start of a log looks like BuildKit / apt / pip output."""
    return sum(1 for ln in head.splitlines()[:200] if BUILD_LOG_MARKERS.search(ln)) >= 3

# Fields whose quoted value is a device or user name. The optional backslash
# before each quote covers both a bare JSON field ("Hostname":"laptop") and
# the same field JSON-escaped inside a logtail "text" value
# (\"Hostname\":\"laptop\", or Go's %v output Hostname:\"laptop\") with one
# rule, without ever touching the escaping itself.
JSON_NAME_FIELDS = (
    r'(?i)\b(?:host)?name(?:\\?")?\s*[:=]\s*\\?"'
    r'(?P<jsonval>(?:[^"\\]|\\.){1,128}?)\\?"'
)


# --------------------------------------------------------------------------
# The user's own entries (idea 670): plain words/phrases and regexes.
# --------------------------------------------------------------------------

MAX_CUSTOM_ENTRIES = 500
MAX_CUSTOM_LENGTH = 1024

# An address that starts where a term could match; see _Terms.source. The local
# part is capped (RFC 5321: 64) so the lookahead stays cheap at every word start.
_EMAIL_FROM_START = r"[A-Za-z0-9._%+-]{1,64}(?:@|%40)[A-Za-z0-9.-]+\.[A-Za-z]{2,}"
# A built-in placeholder; a custom entry is never matched inside one.
PLACEHOLDER_SPLIT = re.compile(r"\[[A-Z0-9]+-[0-9a-f]+\]")
_LEADING_FLAGS = re.compile(r"^\(\?([aiLmsux]+)\)")
_NUMERIC_REF = re.compile(r"(?<!\\)(?:\\\\)*\\[1-9]")
# Texts a pattern is tried on to catch one that matches the empty string.
_EMPTY_PROBES = ("", "a", " ", "a b", "Ab1_-.@/:", "Hello World 123 foo.bar\n")


class CustomEntryError(ValueError):
    """A user's term or regex that cannot be used. `kind` is "term" or "pattern",
    `index` its position in the list it came in (0-based; None when the whole
    list is at fault)."""

    def __init__(self, kind: str, index: int | None, reason: str) -> None:
        super().__init__(reason if index is None else f"{kind} {index}: {reason}")
        self.kind = kind
        self.index = index
        self.reason = reason


def _wrap_pattern(pattern: str) -> str:
    """The pattern as one non-capturing group. A leading global flag `(?i)` is
    only legal at the start of a whole pattern, so it becomes `(?i:...)`."""
    m = _LEADING_FLAGS.match(pattern)
    if m:
        return f"(?{m.group(1)}:{pattern[m.end():]})"
    return f"(?:{pattern})"


def _check_pattern(index: int, pattern: str) -> str:
    """Validate one regex on its own, with the same engine that will run it, and
    return its wrapped form. Raises CustomEntryError."""
    def bad(reason: str) -> CustomEntryError:
        return CustomEntryError("pattern", index, reason)

    if not isinstance(pattern, str) or not pattern.strip():
        raise bad("empty")
    if len(pattern) > MAX_CUSTOM_LENGTH:
        raise bad(f"longer than {MAX_CUSTOM_LENGTH} characters")
    try:
        compiled = re.compile(pattern)
    except re.error as exc:
        raise bad(f"invalid regular expression: {exc}") from exc
    # The pattern joins the redactor's combined one, where group names and numbers
    # are shared: a name could clash with a rule's, `\1` would point one group off.
    if compiled.groupindex:
        raise bad("named groups are not supported; use (?:...) or plain (...)")
    if _NUMERIC_REF.search(pattern) or "(?(" in pattern:
        raise bad("group references and conditionals are not supported")
    wrapped = _wrap_pattern(pattern)
    try:
        wrapped_re = re.compile(wrapped)
    except re.error as exc:
        raise bad(f"invalid regular expression: {exc}") from exc
    # An empty match would put a placeholder between every character.
    if any(m.end() == m.start() for probe in _EMPTY_PROBES for m in wrapped_re.finditer(probe)):
        raise bad("matches the empty string")
    return wrapped


def _check_term(index: int, term) -> str:
    if not isinstance(term, str) or not term.strip():
        raise CustomEntryError("term", index, "empty")
    term = term.strip()
    if len(term) > MAX_CUSTOM_LENGTH or "\n" in term or "\r" in term:
        raise CustomEntryError("term", index, "too long or spans lines")
    return term


# --- Own words and their variants (idea 822) ---------------------------------------
#
# A word entry matches more than its exact text: a suffix of letters (4+ character
# entries), the spellings a/ae/ä, o/oe/ö, u/ue/ü and ss/ß, the parts of a phrase
# joined by a separator or by nothing (two parts also as "Last, First"), and the
# URL, JSON and HTML encodings of non-ASCII letters. `_Terms` builds the regex for
# that and maps a match back to its entry, so every variant gets one placeholder.
# Compile and leak check share it, so they cannot drift apart.

# One spelling class per umlaut: the ASCII fallbacks, the letter, and its URL-encoded
# (%C3%A4), JSON (\u00e4) and HTML (&auml;, &#228;, &#xe4;) forms in both cases.
_A = r"(?:a[e]?|ä|%C3%[8A]4|\\u00[ec]4|&auml;|&#(?:228|196);|&#x[ec]4;)"
_O = r"(?:o[e]?|ö|%C3%[9B]6|\\u00[fd]6|&ouml;|&#(?:246|214);|&#x[fd]6;)"
_U = r"(?:u[e]?|ü|%C3%[9B]C|\\u00[fd]c|&uuml;|&#(?:252|220);|&#x[fd]c;)"
_SZ = r"(?:ss|ß|%C3%9F|\\u00df|&szlig;|&#223;|&#xdf;)"
_SPELLING = {"a": _A, "ä": _A, "ae": _A, "o": _O, "ö": _O, "oe": _O,
             "u": _U, "ü": _U, "ue": _U, "ß": _SZ, "ss": _SZ}
# Between the parts of a phrase: one to three separators, or none.
_PART_SEP = r"(?:[ ._+-]{1,3}|%20)?"
# "Last, First" and "Last First", also URL-encoded.
_REVERSED_SEP = r"(?:(?:,|%2C)(?:[ +]|%20)?|[ +]|%20)"
# A term starts right after a %XX escape (`q=hello%20Mueller`) too, not only at a word start.
_AFTER_ESCAPE = r"(?<=%[0-9a-f]{2})"


def _edge_before(ch: str) -> str:
    """What may not come right before an entry that starts with `ch`. Only the
    entry's own kind of character counts as "the same word": a letter edge
    stops at a letter, a digit edge at a letter or digit. `_` and digits next
    to a letter are separators, so `dev_name`, `NAME_X` and `name2` all match
    (`\\w` counts `_` and digits as word characters and let them through)."""
    if ch.isalpha():
        return r"(?<![^\W\d_])"
    if ch.isdigit():
        return r"(?<![^\W_])"
    return r"(?<!\w)"


def _edge_after(ch: str) -> str:
    """What may not come right after an entry that ends with `ch`; see _edge_before."""
    if ch.isalpha():
        return r"(?![^\W\d_])"
    if ch.isdigit():
        return r"(?![^\W_])"
    return r"(?!\w)"


_SUFFIX_MIN_LENGTH = 4
_LETTERS = re.compile(r"[^\W\d_]+")
_SEPARATORS = re.compile(r"[\s._+,-]+")
_UNICODE_ESCAPE = re.compile(r"\\u([0-9a-fA-F]{4})")


def _char_source(ch: str) -> str:
    """One literal character; a non-ASCII one also as its URL, JSON and HTML encodings."""
    if ch.isascii():
        return re.escape(ch)
    forms = {re.escape(ch)}
    for c in {ch, ch.upper(), ch.lower()}:
        forms.add("".join(f"%{b:02X}" for b in c.encode("utf-8")))
        forms.add(f"&#{ord(c)};")
        forms.add(f"&#x{ord(c):x};")
        if ord(c) < 0x10000:
            forms.add(re.escape(f"\\u{ord(c):04x}"))
    return "(?:" + "|".join(sorted(forms)) + ")"


def _word_source(word: str) -> str:
    """The regex for one lower-cased word with every spelling variant."""
    out = []
    i = 0
    while i < len(word):
        for size in (2, 1):
            piece = word[i:i + size]
            if piece in _SPELLING:
                out.append(_SPELLING[piece])
                i += size
                break
        else:
            out.append(_char_source(word[i]))
            i += 1
    return "".join(out)


def _first_chars(word: str) -> set[str]:
    """Every character a variant of the lower-cased word can start with."""
    first = word[0]
    if word[:2] in _SPELLING:
        first = word[:2]
    if first in _SPELLING:
        other = {"a": "ä", "o": "ö", "u": "ü", "s": "ß", "ä": "a", "ö": "o", "ü": "u", "ß": "s"}
        return {first[0], other[first[0]], "%", "&", "\\"}
    if first.isascii():
        return {first}
    return {first, first.upper(), "%", "&", "\\"}


def _term_key(text: str) -> str:
    """What every variant of a word has in common: decoded (%XX, \\uXXXX, HTML
    entities), lower case, umlauts and ae/oe/ue folded, ß as ss, separators gone."""
    text = html.unescape(_UNICODE_ESCAPE.sub(lambda m: chr(int(m.group(1), 16)), unquote(text)))
    text = text.casefold()
    for umlaut, plain in (("ä", "a"), ("ö", "o"), ("ü", "u")):
        text = text.replace(umlaut, plain)
    text = text.replace("ae", "a").replace("oe", "o").replace("ue", "u")
    return _SEPARATORS.sub("", text)


class _Terms:
    """The user's words (checked, stripped, one per lower-cased text) as one regex
    of variants, and the way back from a matched text to its entry."""

    def __init__(self, entries: list[str]) -> None:
        self._alts: list[str] = []
        starts: set[str] = set()
        # key of a variant -> (the entry lower-cased, whether a suffix may follow)
        self._keys: dict[str, tuple[str, bool]] = {}
        for entry in sorted(entries, key=lambda t: (-len(t), t.lower())):
            canonical = entry.lower()
            parts = canonical.split()
            words = [_word_source(p) for p in parts]
            starts |= _first_chars(parts[0]) | _first_chars(parts[-1])
            forward = (_PART_SEP.join(words), len(parts[-1]) >= _SUFFIX_MIN_LENGTH,
                       parts[0][0], parts[-1][-1])
            forms = [(forward, _term_key(canonical))]
            if len(parts) == 2:
                reverse = (_REVERSED_SEP.join(reversed(words)), len(parts[0]) >= _SUFFIX_MIN_LENGTH,
                           parts[1][0], parts[0][-1])
                forms.append((reverse, _term_key(parts[1] + parts[0])))
            alts = []
            for (body, suffixable, first, last), key in forms:
                start = f"(?:{_edge_before(first)}|{_AFTER_ESCAPE})"
                alts.append(start + body + (r"[^\W\d_]*" if suffixable else "") + _edge_after(last))
                if key and (key not in self._keys or canonical < self._keys[key][0]):
                    self._keys[key] = (canonical, suffixable)
            self._alts.append("(?:" + "|".join(alts) + ")")
        self._lengths = sorted({len(k) for k in self._keys}, reverse=True)
        # A cheap test before the long alternation, which is tried at every word start.
        self._start = "[" + "".join(re.escape(c) for c in sorted(starts)) + "]"

    def source(self, email_guard: bool) -> str:
        """The case-insensitive alternation, longest entry first. With `email_guard`
        a variant steps aside where an address starts, or `alice@example.com` would
        become `[TERM-…]@example.com`: the email rule then tokenises the whole address."""
        guard = f"(?!{_EMAIL_FROM_START})" if email_guard else ""
        return f"(?i:(?={self._start}){guard}(?:{'|'.join(self._alts)}))"

    def entry(self, matched: str) -> str | None:
        """The entry (lower-cased) a matched text is a variant of, or None."""
        key = _term_key(matched)
        for length in self._lengths:
            if length > len(key):
                continue
            hit = self._keys.get(key[:length])
            if hit and (length == len(key) or (hit[1] and _LETTERS.fullmatch(key, length))):
                return hit[0]
        return None


def _clean_terms(terms: list[str] | None) -> list[str]:
    """Each term checked and stripped, one per lower-cased text."""
    clean: list[str] = []
    seen: set[str] = set()
    for i, raw in enumerate(terms or []):
        t = _check_term(i, raw)
        if t.lower() not in seen:
            seen.add(t.lower())
            clean.append(t)
    return clean


def _custom_source(terms: list[str], patterns: list[str]) -> tuple[str, _Terms | None]:
    """The regex source of the `term` alternative (every word with its variants,
    longest first, then each pattern) and the words' `_Terms`. Raises CustomEntryError."""
    clean = _clean_terms(terms)
    wrapped = [_check_pattern(i, p) for i, p in enumerate(patterns)]
    if len(clean) + len(wrapped) > MAX_CUSTOM_ENTRIES:
        raise CustomEntryError("term", None, f"more than {MAX_CUSTOM_ENTRIES} entries")
    words = _Terms(clean) if clean else None
    alts = [words.source(email_guard=True)] if words else []
    alts.extend(wrapped)
    return "(?:" + "|".join(alts) + ")", words


def compile_custom(terms: list[str] | None, patterns: list[str] | None) -> list[re.Pattern[str]]:
    """The user's entries as compiled matchers, for the leak check: one for the
    terms together, one per pattern. A term counts as a leak wherever the redactor
    would have replaced it, variants included."""
    matchers: list[re.Pattern[str]] = []
    clean = _clean_terms(terms)
    if clean:
        matchers.append(re.compile(_Terms(clean).source(email_guard=False)))
    for i, p in enumerate(patterns or []):
        matchers.append(re.compile(_check_pattern(i, p)))
    return matchers


def read_entry_file(path: Path) -> list[str]:
    """One entry per line; blank lines are skipped."""
    return [ln.strip() for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]


# How many distinct redacted values a Redactor remembers for the caller to show.
MAX_LISTED_VALUES = 2000


class Redactor:
    def __init__(
        self,
        salt: bytes,
        hosts: list[str] | None = None,
        keep_private: bool = True,
        keep_tailscale_ips: bool = True,
        keep_tailnet_domains: bool = True,
        keep_short_keys: bool = False,
        redact_names: bool = False,
        profile: str = "default",
        terms: list[str] | None = None,
        patterns: list[str] | None = None,
    ) -> None:
        if profile not in PROFILES:
            raise ValueError(f"unknown profile {profile!r}")
        # The user's own words and regexes (idea 670), one `term` alternative that
        # goes before every other rule. Raises CustomEntryError (a ValueError).
        custom, self._terms = _custom_source(terms or [], patterns or []) if (terms or patterns) else (None, None)
        self._term_values: dict[str, str] = {}
        self.profile = profile
        self.build = profile == "build"
        # webpack chunk tags like `{1} [aBcDe]` are not peer keys in a build log.
        keep_short_keys = keep_short_keys or self.build
        self.salt = salt
        self.keep_private = keep_private
        self.keep_tailscale_ips = keep_tailscale_ips
        self.keep_tailnet_domains = keep_tailnet_domains
        self.stats: Counter[str] = Counter()
        # What was replaced, (kind, original text) -> [placeholder, count], so a web
        # screen can show it to the person who sent the log. Memory only: these are
        # the raw values, so never write or log them.
        self.values: dict[tuple[str, str], list] = {}
        self._unlisted: set[int] = set()

        def scoped(pat: str) -> str:
            # Global flags are only legal at the start of a combined pattern,
            # so per-rule (?i) becomes a scoped (?i:...) group.
            return f"(?i:{pat[4:]})" if pat.startswith("(?i)") else pat

        rules = [r for r in RULES if not (keep_short_keys and r[0] == "shortkey")]

        def build(rules: list[tuple[str, str]]) -> re.Pattern[str]:
            parts = [f"(?P<{name}>{scoped(pat)})" for name, pat in rules]
            if redact_names:
                parts.append(scoped(JSON_NAME_FIELDS))
            if any(hosts or ()):
                # Any case, and `_` or a digit next to a letter is a separator (as
                # for own words); `.` and `-` still join a longer host name.
                alts = "|".join(
                    rf"(?<![.-]){_edge_before(h[0])}{re.escape(h)}(?!-){_edge_after(h[-1])}"
                    for h in sorted(hosts, key=len, reverse=True) if h)
                parts.insert(0, f"(?P<host>(?i:{alts}))")
            if custom:
                parts.insert(0, f"(?P<term>{custom})")
            return re.compile("|".join(parts))

        self._build = build
        self._rules = rules
        # One compiled pattern per combination of open gates, built on first use.
        self._patterns: dict[frozenset[str], re.Pattern[str]] = {}
        self.pattern = build(rules)
        self.base_pattern = self._pattern_for(frozenset())
        self.name_field_re = re.compile(JSON_NAME_FIELDS)

    # -- placeholder construction ------------------------------------------

    def token(self, kind: str, value: str, width: int = 6, shown: str | None = None) -> str:
        """The placeholder for `value`, counted in `stats` and remembered in `values`
        under `shown` (the text as it stood in the log) when that differs."""
        digest = hmac.new(self.salt, value.encode("utf-8", "replace"), blake2b).hexdigest()
        placeholder = f"[{kind.upper()}-{digest[:width]}]"
        self.stats[kind] += 1
        key = (kind, value if shown is None else shown)
        if (seen := self.values.get(key)) is not None:
            seen[1] += 1
        elif len(self.values) < MAX_LISTED_VALUES:
            self.values[key] = [placeholder, 1]
        else:
            self._unlisted.add(hash(key))
        return placeholder

    @property
    def unlisted_values(self) -> int:
        """Distinct values replaced but left out of `values` because it was full."""
        return len(self._unlisted)

    # -- per-match handling -------------------------------------------------

    def _ip(self, raw: str) -> str:
        text = raw
        zone = ""
        if "%" in text:
            text, _, zone = text.partition("%")
            zone = "%" + zone
        try:
            addr = ipaddress.ip_address(text)
        except ValueError:
            return raw  # not an address: a timestamp, a version, a ratio
        if text in KEEP_EXACT or any(addr in net for net in KEEP_NETS):
            return raw
        # Before the private check: fd7a:115c:a1e0::/48 lies inside fc00::/7.
        if any(addr in net for net in TAILSCALE_NETS):
            if self.keep_tailscale_ips:
                return raw
            return self.token("tsip", text) + zone
        if self.keep_private and any(addr in net for net in PRIVATE_NETS):
            return raw
        kind = "ip6" if addr.version == 6 else "ip4"
        if any(addr in net for net in PRIVATE_NETS):
            kind = "lan" + str(addr.version)
        return self.token(kind, text) + zone

    @staticmethod
    def _build_url_kept(parsed, host: str) -> bool:
        if "@" in parsed.netloc or not host:
            return False  # credentials in the URL are never kept
        return any(host == h or host.endswith("." + h) for h in BUILD_KEEP_URL_HOSTS)

    def _term_value(self, raw: str) -> str:
        """What a `term` match is tokenised from: the lower-cased entry for a variant
        of a word ("Anna", "ANNA" and "Annas" are one placeholder), else the
        matched text lower-cased (a pattern's match)."""
        value = self._term_values.get(raw)
        if value is None:
            value = (self._terms.entry(raw) if self._terms else None) or raw.lower()
            if len(self._term_values) >= 4096:
                self._term_values.clear()
            self._term_values[raw] = value
        return value

    def _replace(self, m: re.Match[str]) -> str:
        kind = GROUP_KIND.get(m.lastgroup or "", m.lastgroup or "")
        raw = m.group()

        if kind == "term":
            # A pattern that matched nothing (a lookahead alone) has nothing to replace.
            return self.token("term", self._term_value(raw), shown=raw) if raw else raw

        if kind in ("ipv4", "ipv6"):
            return self._ip(raw)

        if kind == "tailnet" and self.keep_tailnet_domains:
            return raw

        if kind == "jsonval":
            # Only the value inside the quotes is replaced; keep the field name.
            inner = m.group("jsonval")
            if not inner or inner.lower() in ("", "unknown", "null"):
                return raw
            return raw.replace(inner, self.token("name", inner.lower()))

        if kind == "bugmarker":
            # Only the public log ID is identifying; the timestamp and random
            # suffix stay visible. Tokenised under "logid", not "bugmarker",
            # so the same ID gets the same token whether it showed up here or
            # behind a "LogID:" label elsewhere in the log.
            bugid = m.group("bugid")
            return raw.replace(bugid, self.token("logid", bugid))

        if kind in ("key", "nodeid", "logid", "oauth"):
            # Keep the label ("nodekey:", "LogID: ") and replace only the value.
            tail = re.search(r"[0-9A-Za-z._~+/-]{8,}={0,2}$", raw)
            if tail:
                return raw[: tail.start()] + self.token(kind, tail.group())
            return self.token(kind, raw)

        if kind == "zrequester":
            group = next(g for g in ("zrealm", "zsub", "zin") if m.group(g))
            realm = m.group(group)
            if realm.lower() in KEEP_REALMS:
                return raw
            start, end = m.start(group) - m.start(), m.end(group) - m.start()
            return raw[:start] + self.token("realm", realm.lower()) + raw[end:]

        if kind == "zusername":
            val = m.group("zuval")
            if "@" in val:
                local, _, domain = val.partition("@")
                new = f"{self.token('user', local.lower())}@{self.token('domain', domain.lower())}"
            else:
                new = self.token("user", val.lower())
            return "username=" + new

        if kind == "dispname":
            if m.group("dnameq") is not None:
                return f'"{self.token("name", m.group("dnameq").lower())}" '
            return self.token("name", m.group("dnameu").lower()) + " "

        if kind == "authheader":
            return m.group("ahkeep") + self.token("auth", m.group("ahval"))

        if kind == "password":
            val = m.group("pwval")
            if val.lower() in PASSWORD_KEEP:
                return raw
            return m.group("pwkeep") + self.token("password", val)

        if kind == "sid":
            return m.group("sidkeep") + self.token("sid", m.group("sidval"))

        if kind == "mxid":
            sigil, local = m.group("mxsig"), m.group("mxlocal")
            # Decoded first, so the encoded and the plain form get one placeholder.
            name = unquote(unquote(local))
            if m.group("mxat"):
                local_tok = self.token("user", name.lower())
            else:  # a room id is case-sensitive, an alias is not
                local_tok = self.token("room", name if sigil.endswith(("!", "21")) else name.lower())
            return (f"{sigil}{local_tok}{m.group('mxsep')}"
                    f"{self.token('domain', m.group('mxserver').lower())}{m.group('mxport') or ''}")

        if kind == "mxref":
            if m.group("mcserver") is not None:
                return (f"mxc://{self.token('domain', m.group('mcserver').lower())}/"
                        f"{self.token('media', m.group('mcmedia'))}")
            if m.group("mdkeep") is not None:
                return (f"{m.group('mdkeep')}{self.token('domain', m.group('mdserver').lower())}/"
                        f"{self.token('media', m.group('mdmedia'))}")
            if m.group("rmid") is not None:
                return m.group("rmsig") + self.token("room", m.group("rmid"))
            if m.group("evid") is not None:
                return m.group("evsig") + self.token("event", m.group("evid"))
            return (f"{m.group('evsig')}{self.token('event', m.group('evold'))}{m.group('evsep')}"
                    f"{self.token('domain', m.group('evserver').lower())}")

        if kind == "username":
            if (val := m.group("unreq")) is not None:
                return raw if keep_username(val) else self.token("user", val.lower())
            val = m.group("unval")
            if keep_username(val):
                return raw
            return m.group("unkeep") + self._name_token(m.group("unlabel"), val)

        if kind == "certcn":
            return "CN=" + self.token("cn", m.group("cnval"))

        if kind == "sshuser":
            return self.token("user", raw.lower())

        if kind == "ovpnpeer":
            return self.token("cn", m.group("ovval"))

        if kind == "uploadpath":
            return m.group("upkeep") + self.token("upload", m.group("upval"))

        if kind == "medialink":
            return self.token("media", raw)

        if kind == "mediaid":
            keep, val = next((k, v) for k, v in (("mikeep", "mival"), ("mlkeep", "mlval"),
                                                 ("mskeep", "msval")) if m.group(v))
            return m.group(keep) + self.token("media", m.group(val))

        if kind == "sessionpath":
            return m.group("spkeep") + self.token("session", m.group("spval"))

        if kind == "cappath":
            return m.group("capkeep") + self.token("cappath", m.group("capval"))

        if kind == "login":
            prefix = m.group("loginprefix")
            local, _, domain = m.group("loginval").partition("@")
            # Same "user"/"domain" tokens the email rule uses, so a login
            # correlates with any matching address seen elsewhere.
            return (f"{prefix}{self.token('user', local.lower())}"
                    f"@{self.token('domain', domain.lower())}")

        if kind == "url":
            try:
                parsed = urlsplit(raw)
            except ValueError:
                # A malformed/unbalanced-looking netloc (e.g. text mangled by
                # an earlier redaction pass): safest is to hash it whole
                # rather than raise, or leave a partial URL unredacted.
                return self.token("url", raw)
            host = (parsed.hostname or "").lower()
            if host in URL_KEEP_HOST_ONLY:
                return f"{parsed.scheme}://{host}"
            if host in URL_KEEP_HOST_AND_PATH or any(
                host.endswith("." + h) for h in URL_KEEP_HOST_AND_PATH
            ):
                return f"{parsed.scheme}://{host}{parsed.path}"
            if self.build and self._build_url_kept(parsed, host):
                return f"{parsed.scheme}://{parsed.netloc.lower()}{parsed.path}"
            # Query strings carry the identifying material (profile/device
            # ids); never kept, so the whole thing becomes one token.
            return self.token("url", raw)

        if kind == "ssid":
            for group in ("ssidq", "ssidu", "ssidk"):
                inner = m.group(group)
                if inner is None:
                    continue
                if inner.strip() in _SSID_SKIP:
                    return raw
                return raw.replace(inner, self.token("ssid", inner), 1)
            return raw

        if kind == "userpath":
            head, _, user = raw.rpartition("\\")
            return f"{head}\\{self.token('user', user.lower())}"

        if kind == "unixpath":
            head, _, user = raw.rpartition("/")
            if self.build and user in BUILD_KEEP_UNIX_USERS:
                return raw
            return f"{head}/{self.token('user', user.lower())}"

        if kind == "email":
            sep = "@" if "@" in raw else "%40"
            local, _, domain = raw.partition(sep)
            return f"{self.token('user', local.lower())}{sep}{self.token('domain', domain.lower())}"

        if kind == "host":
            # Same namespace as quoted name= values, so a device gets one token.
            return self.token("name", raw.lower())

        return self.token(kind, raw)

    def _name_token(self, label: str, value: str) -> str:
        """The placeholder for a labelled name: a display name like the one next to
        an email, anything else the same `user` as in an address or a Matrix id."""
        if _NAME_LABEL_RE.fullmatch(label):
            return self.token("name", value.lower())
        at = "@" if value.startswith("@") else ""
        return at + self.token("user", value[len(at):].lower())

    def _sql(self, m: re.Match[str]) -> str:
        if m.group("sqlkey") is not None or m.group("sqlrow") is not None:
            return self.token("sql", m.group())
        lit = m.group("sqllit")
        if not lit:
            return m.group()
        return f"'{self.token('sql', lit)}{m.group('sqlend')}"

    def _pattern_for(self, gates: frozenset[str]) -> re.Pattern[str]:
        pattern = self._patterns.get(gates)
        if pattern is None:
            allowed = frozenset().union(*(RULE_GATES[g][0] for g in gates))
            pattern = self._build([r for r in self._rules
                                   if r[0] not in GATED_RULES or r[0] in allowed])
            self._patterns[gates] = pattern
        return pattern

    def _sub(self, text: str) -> str:
        low = text.lower()
        if not _ANY_TRIGGER.search(low):
            return self.base_pattern.sub(self._replace, text)
        gates = frozenset(
            gate for gate, (_, triggers) in RULE_GATES.items()
            if any(t in low if isinstance(t, str) else t.search(text) for t in triggers)
        )
        return self._pattern_for(gates).sub(self._replace, text)

    def _scrub_sql(self, text: str) -> str:
        out, pos = [], 0
        for m in SQL_PART.finditer(text):
            out.append(self._sub(text[pos:m.start()]))
            out.append(self._sql(m))
            pos = m.end()
        out.append(self._sub(text[pos:]))
        return "".join(out)

    def _scrub_entry(self, text: str) -> str:
        """One log entry: a line, or a whole JSONL value. Everything after a
        Postgres SQL marker has its literals tokenised as well."""
        m = SQL_MARKER.search(text)
        if not m:
            return self._sub(text)
        return self._sub(text[:m.end()]) + self._scrub_sql(text[m.end():])

    def _scrub_value(self, value):
        if isinstance(value, str):
            return self._scrub_entry(value)
        if isinstance(value, list):
            return [self._scrub_value(v) for v in value]
        if isinstance(value, dict):
            return {k: self._scrub_field(k, v) for k, v in value.items()}
        return value

    def _scrub_field(self, key: str, value):
        if not isinstance(value, str) or not value:
            return self._scrub_value(value)
        if key in JSON_ID_FIELDS:
            return self.token(JSON_ID_FIELDS[key], value)
        placeholder = self.labelled_field(key, value)
        return self._scrub_entry(value) if placeholder is None else placeholder

    def labelled_field(self, key: str, value: str) -> str | None:
        """The placeholder for a structured field that holds a user or display name,
        else None. Such a value has no label inside it for the text rules to match;
        a caller that walks parsed rows itself asks this for each field."""
        if (label := label_key(key)) and is_labelled_name(value):
            return self._name_token(label.group(), value)
        return None

    def scrub(self, text: str) -> str:
        out = []
        # "\n" only: splitlines() would also cut a JSONL row at a literal U+2028.
        for line in re.findall(r"[^\n]*\n|[^\n]+", text):
            body = line.rstrip("\r\n")
            row = json_row(body)
            if row is not None:
                out.append(json.dumps(self._scrub_value(row), ensure_ascii=False,
                                      separators=(",", ":")) + line[len(body):])
            else:
                out.append(self._scrub_entry(line))
        return "".join(out)


def load_salt(path: Path | None) -> bytes:
    if path is None:
        return os.urandom(32)
    if path.exists():
        return path.read_bytes()
    salt = os.urandom(32)
    path.write_bytes(salt)
    try:
        path.chmod(0o600)
    except OSError:
        pass  # Windows
    return salt


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Redact identifying data from VPN, chat-server and service logs.",
        epilog="Reads stdin when no files are given. Output goes to stdout "
               "unless --in-place is used.",
    )
    p.add_argument("files", nargs="*", type=Path, help="log files to scrub")
    p.add_argument("--salt-file", type=Path,
                   help="persist the HMAC salt here for stable tokens across runs")
    p.add_argument("--hosts", default="",
                   help="comma-separated device/user names to redact literally")
    p.add_argument("--hosts-file", type=Path,
                   help="file with one name per line, added to --hosts")
    p.add_argument("--redact-private", dest="keep_private", action="store_false",
                   help="also redact RFC1918 / link-local addresses (default: left intact)")
    p.add_argument("--redact-tailscale-ips", dest="keep_tailscale_ips", action="store_false",
                   help="also redact 100.64.0.0/10 and fd7a:115c:a1e0::/48 (default: left intact)")
    p.add_argument("--redact-tailnet", dest="keep_tailnet_domains", action="store_false",
                   help="also redact *.ts.net domains (default: left intact)")
    p.add_argument("--keep-short-keys", action="store_true",
                   help="leave bracketed [aBcDe] peer key prefixes intact")
    p.add_argument("--profile", choices=PROFILES, default="default",
                   help="'build' keeps public package sources, image users and webpack "
                        "tags readable in package-manager / image-build logs")
    p.add_argument("--terms-file", type=Path,
                   help="file with one word or phrase per line, redacted as [TERM-...] "
                        "(case-insensitive, whole words)")
    p.add_argument("--patterns-file", type=Path,
                   help="file with one regular expression per line, redacted as [TERM-...]")
    p.add_argument("--redact-names", action="store_true",
                   help="also redact quoted name=/hostname= field values (default: left intact)")
    p.set_defaults(keep_private=True, keep_tailscale_ips=True, keep_tailnet_domains=True)
    p.add_argument("--in-place", action="store_true",
                   help="write <file>.redacted next to each input")
    p.add_argument("--stats", action="store_true",
                   help="print a redaction tally to stderr")
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)

    hosts = [h.strip() for h in args.hosts.split(",") if h.strip()]
    if args.hosts_file:
        hosts += [ln.strip() for ln in args.hosts_file.read_text().splitlines() if ln.strip()]

    try:
        red = Redactor(
            salt=load_salt(args.salt_file),
            hosts=hosts,
            keep_private=args.keep_private,
            keep_tailscale_ips=args.keep_tailscale_ips,
            keep_tailnet_domains=args.keep_tailnet_domains,
            keep_short_keys=args.keep_short_keys,
            redact_names=args.redact_names,
            profile=args.profile,
            terms=read_entry_file(args.terms_file) if args.terms_file else None,
            patterns=read_entry_file(args.patterns_file) if args.patterns_file else None,
        )
    except CustomEntryError as exc:
        print(f"log_redact: {exc}", file=sys.stderr)
        return 2

    if not args.files:
        sys.stdout.write(red.scrub(sys.stdin.read()))
    else:
        for path in args.files:
            text = path.read_text(encoding="utf-8", errors="replace")
            out = red.scrub(text)
            if args.in_place:
                dest = path.with_suffix(path.suffix + ".redacted")
                dest.write_text(out, encoding="utf-8")
                print(f"{path} -> {dest}", file=sys.stderr)
            else:
                sys.stdout.write(out)

    if args.stats:
        total = sum(red.stats.values())
        print(f"\n{total} replacements:", file=sys.stderr)
        for kind, n in red.stats.most_common():
            print(f"  {kind:<9} {n}", file=sys.stderr)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
