# What datactl can read, and what it says when it cannot

datactl looks at the content of a file, not at its name. It opens containers, reads what is inside, and reports how much of the file it saw. A file that nobody could read is never shown as clean.

## Result of reading a file

| Status | Meaning |
|---|---|
| `complete` | Everything readable was read. |
| `partial` | Some of it was read. The reasons say what is missing and where. |
| `unsupported` | The format is known but this version does not read it, or it is no format that datactl knows. |
| `encrypted` | It needs a key or a password. |
| `corrupt` | It claims a format and cannot be read as one. |
| `empty` | There is nothing in it. |

A policy decides what happens to content that could not be inspected. The built-in templates hold it back.

## Formats

| Kind | Read | Not read |
|---|---|---|
| Text | Plain text, Markdown, source code, logs, configuration (`ini`, `env`, `properties`, TOML), RTF, HTML | |
| Structured | CSV and other delimited text, JSON, JSON lines, XML, YAML, SQL dumps | |
| Office | Word, Excel and PowerPoint since 2007 with comments, tracked changes, hidden sheets, embedded files and macros; OpenDocument; Outlook `.msg` | Word, Excel and PowerPoint files from before 2007 (`legacy_office`) |
| PDF | Text, forms including XFA data, notes, attached files | Pages that are only a picture, unless text recognition is set up; text whose font does not say which letters it shows |
| Data | Parquet, Avro | ORC |
| Mail | `.eml`, mailboxes, attachments, signed mail in one piece (S/MIME) | Encrypted mail |
| Archives | ZIP, TAR, 7z, gzip, bzip2, xz, zstd, also inside each other | Archives with a password |
| Signed files | `.p7m` and other envelopes of the Cryptographic Message Syntax. The signed file inside is read; the signature is not checked. | |
| Pictures, sound, film | | Text in them, unless a recogniser is set up |

Encrypted content is recognised as such: OpenPGP, S/MIME and CMS, age, OpenSSL `enc`, LUKS volumes, KeePass and PKCS#12 stores, Ansible Vault. Encrypted parts inside a readable text, such as a vault value in a playbook, a SOPS value or a PGP message in a mail, are left out and counted. The rest of the text is read.

## Character sets

UTF-8, UTF-16 and the character set that a file declares are used as they are. For other files datactl looks for the set that explains the bytes: Western, Central European and Turkish Windows sets, ISO 8859-2, the old DOS and Macintosh sets, Cyrillic (Windows, KOI8-R, DOS), Greek, Hebrew, Arabic, Japanese, Korean and Chinese. If none does, the file is `partial` with `uncertain_charset`: digits and plain letters were read, other letters may be wrong. Content that fits no character set is `unsupported`.

## Reasons

Each reason names the place in the file, for example `invoice.zip > page 3`, and never quotes the content.

| Code | What happened | What to do |
|---|---|---|
| `encrypted_content`, `encrypted_document`, `encrypted_archive`, `encrypted_entry` | The file, or one file in a container, needs a key or a password | Scan the unencrypted original where it is kept, or accept the file as not inspected |
| `encrypted_block` | Parts of a readable text are encrypted | As above; the number of parts is in the text of the reason |
| `unrecognised_format` | No format that datactl knows | Say what it is with a review, or exclude it from the scope |
| `legacy_office`, `orc_reader_unavailable`, `unsupported_compression`, `unsupported_filter`, `unsupported_envelope` | The format is known and not read by this version | Convert the file if its content matters |
| `ocr_unavailable`, `image_only_page`, `transcription_unavailable` | A picture or a recording, and no recogniser is set up | Set up a recogniser |
| `ocr_failed`, `transcription_failed` | The recogniser reported an error | Look at the log of the recogniser |
| `embedded_media_not_inspected`, `embedded_message_not_inspected`, `macro_unreadable`, `missing_part` | One part of a document was not read | Open the document to see whether the part matters |
| `corrupt_document`, `corrupt_archive`, `corrupt_entry`, `truncated`, `read_error`, `pdf_stream_error`, `pdf_page_tree_damaged`, `parser_panic` | The file is damaged or ends too early | Check the file at its source. `parser_panic` is a defect in datactl: please report it, without the file |
| `malformed_csv`, `malformed_json`, `malformed_xml`, `malformed_yaml`, `malformed_message`, `malformed_envelope`, `malformed_content`, `unfinished_statement` | The text breaks the rules of its format from the named place on | As above |
| `uncertain_charset`, `undecodable_bytes`, `unknown_charset`, `unknown_transfer_encoding` | The letters or the packing of a text are not known | Save the file as UTF-8 if the content matters |
| `pdf_font_unmapped` | A PDF shows letters without saying which ones they are | Print the document to a new PDF, or use text recognition |
| `max_input_bytes`, `max_extracted_bytes`, `max_ratio`, `max_depth`, `max_entries`, `max_segments`, `max_segment`, `max_columns`, `max_repeat`, `line_too_long`, `html_token_too_large`, `message_too_large`, `yaml_expansion_limit` | A limit was reached that protects the worker from huge or hostile files | Raise the limit of the source if the file is genuine |
| `xml_entities_not_expanded` | The file wants to load or multiply text while it is read. That is never done | Nothing, unless the document needs it |
| `sink_stopped`, `sink_failed`, `canceled` | datactl stopped reading: enough was sampled, or the scan was interrupted | Nothing; an interrupted scan goes on by itself |
