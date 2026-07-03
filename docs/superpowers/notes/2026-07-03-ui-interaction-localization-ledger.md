# UI Interaction Localization Ledger

Supported catalog languages: en source + de/es/fr/ja/ko/zh-Hans/zh-Hant.

Every later UI task must add the source key and all translations to this ledger before adding SwiftUI references.

Keys must be added to `App/Resources/Localizable.xcstrings` in the same commit as the SwiftUI code that references them.

Validation command: `python3 scripts/check-localizations.py`

README filename warning: Simplified Chinese README is `README.zh-CN.md`; String Catalog language code is `zh-Hans`.

| Task | Source key | Context | de | es | fr | ja | ko | zh-Hans | zh-Hant | Checked |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Task 2 Overview Attention Summary | Needs Attention | Overview attention panel title when one or more summary items require attention. | Benötigt Aufmerksamkeit | Requiere atención | À surveiller | 注意が必要 | 주의 필요 | 需要关注 | 需要注意 | yes |
| Task 2 Overview Attention Summary | All Clear | Overview attention panel title when no issue items exist. | Alles in Ordnung | Todo despejado | Tout est normal | 問題なし | 모두 정상 | 全部正常 | 一切正常 | yes |
| Task 2 Overview Attention Summary | No urgent network issues detected. | Overview all-clear detail text. | Keine dringenden Netzwerkprobleme erkannt. | No se detectaron problemas de red urgentes. | Aucun problème réseau urgent détecté. | 緊急のネットワーク問題は検出されていません。 | 긴급한 네트워크 문제가 감지되지 않았습니다. | 未检测到紧急网络问题。 | 未偵測到緊急網路問題。 | yes |
| Task 2 Overview Attention Summary | Threat destinations | Overview attention row label for threat destination count. | Bedrohliche Ziele | Destinos con amenazas | Destinations à risque | 脅威の宛先 | 위협 대상 | 威胁目的地 | 威脅目的地 | yes |
| Task 2 Overview Attention Summary | DNS leaks | Overview attention row label for DNS leak count. | DNS-Lecks | Fugas de DNS | Fuites DNS | DNSリーク | DNS 누출 | DNS 泄漏 | DNS 洩漏 | yes |
| Task 2 Overview Attention Summary | Proxy traffic needs packet capture for byte volume. | Overview attention row for proxied traffic while packet capture is stopped. | Proxy-Datenverkehr benötigt Paketerfassung für das Byte-Volumen. | El tráfico por proxy necesita captura de paquetes para medir el volumen de bytes. | Le trafic proxy nécessite la capture de paquets pour mesurer le volume en octets. | プロキシ通信のバイト量にはパケットキャプチャが必要です。 | 프록시 트래픽의 바이트 볼륨에는 패킷 캡처가 필요합니다. | 代理流量需要数据包捕获来统计字节量。 | 代理流量需要封包擷取才能統計位元組量。 | yes |
| Task 2 Overview Attention Summary | Monitoring is paused. | Overview attention row when monitoring is paused. | Überwachung ist pausiert. | La supervisión está en pausa. | La surveillance est en pause. | モニタリングは一時停止中です。 | 모니터링이 일시 중지되었습니다. | 监控已暂停。 | 監控已暫停。 | yes |
