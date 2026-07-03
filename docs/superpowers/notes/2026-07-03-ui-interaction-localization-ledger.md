# UI Interaction Localization Ledger

Supported catalog languages: en source + de/es/fr/ja/ko/zh-Hans/zh-Hant.

Every later UI task must add the source key and all translations to this ledger before adding SwiftUI references.

Keys must be added to `App/Resources/Localizable.xcstrings` in the same commit as the SwiftUI code that references them.

Validation command: `python3 scripts/check-localizations.py`

README filename warning: Simplified Chinese README is `README.zh-CN.md`; String Catalog language code is `zh-Hans`.

| Task | Source key | Context | de | es | fr | ja | ko | zh-Hans | zh-Hant | Checked |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
