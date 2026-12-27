# Imported public test vectors

These files are untrusted data. No upstream code is built or executed.

## http-desync-guardian

Source: https://github.com/aws/http-desync-guardian
Commit: `e1614877f264e484f63bb04381806b700ed97680`
Licence: Apache License 2.0 (`http-desync-guardian/LICENSE`); copyright notice
in `http-desync-guardian/NOTICE`.

Copied files: the ten `tests/*.yaml` files. All 162 rows are sent to the proxy
by `coded_vectors.go`. Every row is judged by the RFC 9112 message
boundary assertion (upstream receives exactly one unambiguous request or the
proxy returns 4xx or 501). HTTP-3 and HTTP-4 additionally require 400 when
one request has both Transfer-Encoding and Content-Length, or has a bare LF in its head. The upstream `expected.tier` and `expected.reason` labels
are never used as verdicts.

Rows are assigned by request header shape to the matching STD-E id:
41 to `STD-E1` (both Transfer-Encoding and Content-Length shapes), 48 to
`STD-E4` (Transfer-Encoding shapes), 44 to `STD-E5` (Content-Length shapes),
and 29 to `STD-E6` (other malformed request-line/header shapes, the nearest
request-side header-validation id). No row is skipped.

## structured-field-tests

Source: https://github.com/httpwg/structured-field-tests
Commit: `d2631437ac370a3a231be9f1d71aa8bfbf91a007`
Licence: IETF Trust BSD-style licence (`structured-field-tests/LICENSE.md`);
format description in `structured-field-tests/README.md`.

Copied files and rows used (569 rows, none skipped):

- `list.json`: 11 rows for list separators and whitespace.
- `token.json`: 6 rows for tokens in items and lists.
- `token-generated.json`: 256 rows for token bytes and token starts.
- `string.json`: 14 rows for strings and sf-string escaping.
- `string-generated.json`: 256 rows for string bytes and escape sequences.
- `param-list.json`: 21 rows for parameters on list members and items.
- `item.json`: 5 rows for item whitespace boundaries.

Rows that do not apply are in files that were not copied:

- `binary.json` (17 rows): binary byte sequences are not Proxy-Status values.
- `boolean.json` (12 rows): boolean bare items are not Proxy-Status values.
- `date.json` (17 rows): RFC 9651 dates are not Proxy-Status values.
- `dictionary.json` (26 rows): Proxy-Status is a list, not a dictionary.
- `display-string.json` (27 rows): RFC 9651 display strings are not Proxy-Status values.
- `examples.json` (21 rows): mixed examples duplicate types and dictionaries.
- `key-generated.json` (640 rows): dictionary keys, not a Proxy-Status list.
- `large-generated.json` (11 rows): large-input stress rows outside the list/token/string subset.
- `listlist.json` (12 rows): inner lists do not occur in Proxy-Status.
- `number-generated.json` (193 rows): bare numbers are not Proxy-Status values.
- `number.json` (44 rows): bare numbers are not Proxy-Status values; parameter numbers appear in `param-list.json`.
- `param-dict.json` (15 rows): dictionary parameters, not a Proxy-Status list.
- `param-listlist.json` (3 rows): inner-list parameters do not occur in Proxy-Status.
- `serialisation-tests/` directory: serialisation is not parsing of emitted Proxy-Status values.
