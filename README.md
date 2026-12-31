# openvps-resolv-check

أداة بتقرا `/etc/resolv.conf` قبل ما الـ DNS يبوظ: مفيش nameserver، عنوان مش IP، أكتر من 3 سيرفرات، بورت على سطر nameserver، `timeout` أو `attempts` برة المدى اللي الـ resolver بيستخدمه، search domains كتير، `domain` مع `search`، وسطور مش معروفة. بايثون 3 بدون مكتبات.

Reads `/etc/resolv.conf` before DNS stops working: no nameserver, an address that is not an IP, more than three nameservers, a port on a nameserver line, a timeout or attempts value the resolver will not honour, too many search domains, domain together with search, and directives the resolver ignores. Pure Python 3, no dependencies.

## التثبيت / Install

```bash
git clone https://github.com/OpenVPS/openvps-resolv-check.git
cd openvps-resolv-check
```

## الاستخدام / Usage

```bash
# افحص الملف
python3 resolv_check.py /etc/resolv.conf

# من غير ما تفتح ملف
cat /etc/resolv.conf | python3 resolv_check.py -

# JSON للماكينة
python3 resolv_check.py /etc/resolv.conf --json
```

مثال مخرجات / Example output:

```text
/etc/resolv.conf
  line 2    HIGH   bad-nameserver         'not-an-ip' is not an IP address
  line 3    HIGH   bad-nameserver         nameserver with no address
  line 7    HIGH   bad-option-value       timeout 0 gives up before the first answer
  line 8    HIGH   bad-option-value       attempts 'many' is not a number
  line 1    MEDIUM nameserver-port        resolv.conf takes no port, drop ':53'
  line 6    MEDIUM search-too-long        7 search domains, and a resolver reads six
  line 1    LOW    domain-with-search     domain and search together, and search wins
  line 9    LOW    obsolete-sortlist      sortlist is obsolete and most resolvers ignore it
  line 10   LOW    unknown-directive      'dnssec' is not a resolver directive, so it is ignored

summary: 4 high, 2 medium, 3 low
FAILED: findings at the high level
```

## إيه اللي بيتفحص / What it checks

| الخطورة / Severity | القاعدة / Rule | إيه المشكلة / What it catches |
| --- | --- | --- |
| high | `no-nameserver` | مفيش ولا nameserver، فمفيش حاجة بتتحل / nothing resolves |
| high | `bad-nameserver` | العنوان مش IP، أو سطر من غير عنوان / not an IP, or a line with no address |
| high | `bad-option-value` | قيمة option مش رقم، أو `timeout:0` / a value the resolver cannot use |
| medium | `nameserver-port` | `1.1.1.1:53`، والملف مش بياخد بورت / resolv.conf takes no port |
| medium | `too-many-nameservers` | أكتر من 3، والـ resolver بيقرا أول 3 بس / only the first three are read |
| medium | `option-out-of-range` | `timeout` فوق 30، `attempts` فوق 5، `ndots` فوق 15 / values above what a resolver uses |
| medium | `search-too-long` | أكتر من 6 search domains / a resolver reads six |
| medium | `empty-search` | `search` من غير دومين / search with no domain |
| medium | `empty-domain` | `domain` من غير قيمة / domain with no value |
| low | `domain-with-search` | `domain` و`search` مع بعض، والـ search هو اللي بيكسب / search wins |
| low | `obsolete-sortlist` | `sortlist` قديم ومش مستخدم / obsolete |
| low | `unknown-directive` | سطر مش من directives الـ resolver / ignored by the resolver |
| low | `rotate-single` | `options rotate` مع nameserver واحد / does nothing |

بيقرا IPv4 وIPv6، والتعليقات بـ `#` أو `;`، وسطور systemd-resolved زي `options edns0 trust-ad` من غير أي findings. السيرفر المحلي `127.0.0.53` لوحده عادي ومش finding، لأن ده stub بتاع systemd-resolved.

IPv4 and IPv6 are both accepted, comments with `#` or `;` are skipped, and a normal systemd-resolved file (nameserver 127.0.0.53 plus options edns0 trust-ad) passes clean, because that stub is expected.

## إسكات قاعدة / Silencing a rule

```text
# openvps-ignore unknown-directive
# openvps-ignore obsolete-sortlist, rotate-single
# openvps-ignore all
```

سطر تعليق لوحده، ويسكت القواعد اللي بعده في الملف كله / a comment line on its own; it silences the named rules for the whole file.

## الخيارات / Options

- `--fail-on high|any|none`: إمتى يفشل الأمر (الافتراضي `high`) / what fails the run.
- `--json`: مخرجات JSON فيها `file`, `findings`, `summary`, `failed`.

## أكواد الخروج / Exit codes

- `0`: مفيش findings على المستوى المطلوب / nothing at the chosen level.
- `1`: فيه findings بالخطورة المطلوبة / findings at the chosen severity.
- `2`: الملف مش مقروء / the file cannot be read.

## ملاحظة / A note

على Ubuntu وDebian الحديثة، `/etc/resolv.conf` غالباً بيبقى symlink أو ملف بيكتبه systemd-resolved، فأي تعديل فيه بيضيع. عدّل الـ DNS من `/etc/systemd/resolved.conf` أو من الـ netplan، وافحص الملف ده للتأكد بس.

On current Ubuntu and Debian, `/etc/resolv.conf` is usually a symlink or a file systemd-resolved rewrites, so an edit there does not last. Change DNS in `/etc/systemd/resolved.conf` or netplan, and use this check to confirm what is there.

## الترخيص / License

MIT
