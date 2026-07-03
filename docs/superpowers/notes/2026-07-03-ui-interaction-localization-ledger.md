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
| Task 3 Packet Capture Onboarding State Machine | Packet Capture Setup | Packets view setup title. | Paketerfassung einrichten | Configuración de captura de paquetes | Configuration de la capture de paquets | パケットキャプチャの設定 | 패킷 캡처 설정 | 数据包捕获设置 | 封包擷取設定 | yes |
| Task 3 Packet Capture Onboarding State Machine | Install helper | Setup primary action when helper is not registered. | Helfer installieren | Instalar asistente | Installer l'assistant | ヘルパーをインストール | 도우미 설치 | 安装 Helper | 安裝 Helper | yes |
| Task 3 Packet Capture Onboarding State Machine | Approve in System Settings | Setup primary action when helper registration requires approval. | In Systemeinstellungen erlauben | Aprobar en Ajustes del Sistema | Approuver dans Réglages Système | システム設定で承認 | 시스템 설정에서 승인 | 在系统设置中批准 | 在系統設定中核准 | yes |
| Task 3 Packet Capture Onboarding State Machine | Start capture | Setup action when helper is enabled or approval should be retried. | Erfassung starten | Iniciar captura | Démarrer la capture | キャプチャを開始 | 캡처 시작 | 开始捕获 | 開始擷取 | yes |
| Task 3 Packet Capture Onboarding State Machine | Stop capture | Setup action while packet capture is active. | Erfassung stoppen | Detener captura | Arrêter la capture | キャプチャを停止 | 캡처 중지 | 停止捕获 | 停止擷取 | yes |
| Task 3 Packet Capture Onboarding State Machine | Helper ready | Setup status text when helper is enabled. | Helfer bereit | Asistente listo | Assistant prêt | ヘルパー準備完了 | 도우미 준비됨 | Helper 已就绪 | Helper 已就緒 | yes |
| Task 3 Packet Capture Onboarding State Machine | Reinstall helper | Setup recovery action when capture/helper has an error. | Helfer neu installieren | Reinstalar asistente | Réinstaller l'assistant | ヘルパーを再インストール | 도우미 다시 설치 | 重新安装 Helper | 重新安裝 Helper | yes |
| Task 3 Packet Capture Onboarding State Machine | Step %lld of %lld | Setup step counter. | Schritt %lld von %lld | Paso %lld de %lld | Étape %lld sur %lld | ステップ %lld / %lld | 단계 %lld/%lld | 第 %lld 步，共 %lld 步 | 第 %lld 步，共 %lld 步 | yes |
| Task 3 Packet Capture Onboarding State Machine | MatrixNet uses a privileged helper only for packet capture. Monitoring works without it. | Setup explanation that monitoring does not need the privileged helper. | MatrixNet verwendet einen privilegierten Helfer nur für die Paketerfassung. Die Überwachung funktioniert ohne ihn. | MatrixNet usa un asistente con privilegios solo para la captura de paquetes. La supervisión funciona sin él. | MatrixNet utilise un assistant privilégié uniquement pour la capture de paquets. La surveillance fonctionne sans lui. | MatrixNetはパケットキャプチャにのみ特権ヘルパーを使用します。監視はヘルパーなしで動作します。 | MatrixNet은 패킷 캡처에만 권한 있는 도우미를 사용합니다. 모니터링은 도우미 없이 작동합니다. | MatrixNet 仅将特权 Helper 用于数据包捕获。监控无需它也能工作。 | MatrixNet 只會將特權 Helper 用於封包擷取。監控不需要它也能運作。 | yes |
| Task 3 Packet Capture Onboarding State Machine | Approve MatrixNet in Login Items & Extensions, then return here. | Setup instruction after helper registration requires macOS approval. | Erlauben Sie MatrixNet unter Anmeldeobjekte & Erweiterungen und kehren Sie dann hierher zurück. | Aprueba MatrixNet en Ítems de inicio y extensiones, y luego vuelve aquí. | Approuvez MatrixNet dans Ouverture et extensions, puis revenez ici. | 「ログイン項目と機能拡張」でMatrixNetを承認してから、ここに戻ってください。 | 로그인 항목 및 확장 프로그램에서 MatrixNet을 승인한 다음 여기로 돌아오세요. | 在“登录项与扩展”中批准 MatrixNet，然后返回这里。 | 在「登入項目與延伸功能」中核准 MatrixNet，然後回到這裡。 | yes |
| Task 4 Packet Quick Filters | All Packets | Packet quick filter option that shows every protocol family. | Alle Pakete | Todos los paquetes | Tous les paquets | すべてのパケット | 모든 패킷 | 所有数据包 | 所有封包 | yes |
| Task 4 Packet Quick Filters | DNS | Packet quick filter option for DNS packets; existing catalog key reused. | DNS | DNS | DNS | DNS | DNS | DNS | DNS | yes |
| Task 4 Packet Quick Filters | TLS | Packet quick filter option for TLS packets. | TLS | TLS | TLS | TLS | TLS | TLS | TLS | yes |
| Task 4 Packet Quick Filters | HTTP | Packet quick filter option for HTTP packets. | HTTP | HTTP | HTTP | HTTP | HTTP | HTTP | HTTP | yes |
| Task 4 Packet Quick Filters | QUIC | Packet quick filter option for QUIC packets. | QUIC | QUIC | QUIC | QUIC | QUIC | QUIC | QUIC | yes |
| Task 4 Packet Quick Filters | TCP | Packet quick filter option for TCP packets. | TCP | TCP | TCP | TCP | TCP | TCP | TCP | yes |
| Task 4 Packet Quick Filters | UDP | Packet quick filter option for UDP packets. | UDP | UDP | UDP | UDP | UDP | UDP | UDP | yes |
| Task 4 Packet Quick Filters | Protocol Filter | Toolbar menu label for packet protocol quick filters. | Protokollfilter | Filtro de protocolo | Filtre de protocole | プロトコルフィルタ | 프로토콜 필터 | 协议过滤器 | 協定篩選器 | yes |
| Task 4 Packet Quick Filters | Show all packet protocols | Accessibility/help text for the all-protocols packet filter. | Alle Paketprotokolle anzeigen | Mostrar todos los protocolos de paquetes | Afficher tous les protocoles de paquets | すべてのパケットプロトコルを表示 | 모든 패킷 프로토콜 표시 | 显示所有数据包协议 | 顯示所有封包協定 | yes |
| Task 5 Connection Context Actions | Copy App Name | Context menu action that copies the connection or app group display name. | App-Namen kopieren | Copiar nombre de la app | Copier le nom de l’app | アプリ名をコピー | 앱 이름 복사 | 复制应用名称 | 複製應用程式名稱 | yes |
| Task 5 Connection Context Actions | Copy Remote | Context menu action that copies the displayed remote host or IP. | Gegenstelle kopieren | Copiar remoto | Copier la destination | リモートをコピー | 원격 복사 | 复制远端 | 複製遠端 | yes |
| Task 5 Connection Context Actions | Copy Endpoint | Context menu action that copies the displayed remote host or IP with port. | Endpunkt kopieren | Copiar extremo | Copier le point de terminaison | エンドポイントをコピー | 엔드포인트 복사 | 复制端点 | 複製端點 | yes |
| Task 5 Connection Context Actions | Show Matching Packets | Context menu action that opens Packets filtered to the selected connection. | Passende Pakete anzeigen | Mostrar paquetes coincidentes | Afficher les paquets correspondants | 一致するパケットを表示 | 일치하는 패킷 표시 | 显示匹配数据包 | 顯示相符封包 | yes |
| Task 5 Connection Context Actions | Show App Packets | Context menu action that opens Packets filtered to the selected app group. | App-Pakete anzeigen | Mostrar paquetes de la app | Afficher les paquets de l’app | アプリのパケットを表示 | 앱 패킷 표시 | 显示应用数据包 | 顯示應用程式封包 | yes |
| Task 5 Connection Context Actions | Connection Actions | Header for connection row and app group context menu actions. | Verbindungsaktionen | Acciones de conexión | Actions de connexion | 接続アクション | 연결 작업 | 连接操作 | 連線操作 | yes |
| Task 5 Connection Context Actions | Copied | Short confirmation after a copy context action writes to the pasteboard. | Kopiert | Copiado | Copié | コピー済み | 복사됨 | 已复制 | 已複製 | yes |
| Task 6 Watchpoint Templates | Add Watchpoint | Menu label for choosing and adding a watchpoint template; existing catalog key reused. | Beobachtungspunkt hinzufügen | Añadir punto de control | Ajouter un point de surveillance | ウォッチポイントを追加 | 워치포인트 추가 | 添加观察点 | 新增觀察點 | yes |
| Task 6 Watchpoint Templates | Threat connection | Watchpoint template menu item and default rule name for malicious-blocklist connections. | Bedrohliche Verbindung | Conexión con amenaza | Connexion à risque | 脅威接続 | 위협 연결 | 威胁连接 | 威脅連線 | yes |
| Task 6 Watchpoint Templates | Tor exit | Watchpoint template menu item and default rule name for known Tor exit-node connections. | Tor-Ausgang | Salida Tor | Sortie Tor | Tor出口 | Tor 출구 | Tor 出口 | Tor 出口 | yes |
| Task 6 Watchpoint Templates | DNS leak | Watchpoint template menu item and default rule name for cleartext DNS leaks. | DNS-Leck | Fuga de DNS | Fuite DNS | DNSリーク | DNS 누출 | DNS 泄漏 | DNS 洩漏 | yes |
| Task 6 Watchpoint Templates | Unsigned process | Watchpoint template menu item and default rule name for unsigned process connections. | Unsignierter Prozess | Proceso sin firmar | Processus non signé | 未署名プロセス | 서명되지 않은 프로세스 | 未签名进程 | 未簽署程序 | yes |
| Task 6 Watchpoint Templates | High upload | Watchpoint template menu item and default rule name for upload-rate alerts. | Hoher Upload | Subida alta | Téléversement élevé | 高アップロード | 높은 업로드 | 高上传 | 高上傳 | yes |
| Task 6 Watchpoint Templates | Custom watchpoint | Watchpoint template menu item for the existing custom/default rule. | Benutzerdefinierter Beobachtungspunkt | Punto de control personalizado | Point de surveillance personnalisé | カスタムウォッチポイント | 사용자 지정 워치포인트 | 自定义观察点 | 自訂觀察點 | yes |
| Task 6 Watchpoint Templates | Template | Menu section header for watchpoint template choices. | Vorlage | Plantilla | Modèle | テンプレート | 템플릿 | 模板 | 範本 | yes |
| Task 7 Sidebar Status Center | Status | Sidebar status center popover title. | Status | Estado | État | 状態 | 상태 | 状态 | 狀態 | yes |
| Task 7 Sidebar Status Center | Passive Monitor | Sidebar status center row label for passive connection monitoring. | Passive Überwachung | Monitor pasivo | Surveillance passive | パッシブモニター | 수동 모니터 | 被动监控 | 被動監控 | yes |
| Task 7 Sidebar Status Center | Packet Capture | Sidebar status center row label for privileged packet capture. | Paketerfassung | Captura de paquetes | Capture de paquets | パケットキャプチャ | 패킷 캡처 | 数据包捕获 | 封包擷取 | yes |
| Task 7 Sidebar Status Center | Helper | Sidebar status center row label for privileged helper readiness. | Helfer | Asistente | Assistant | ヘルパー | 도우미 | Helper | Helper | yes |
| Task 7 Sidebar Status Center | DNS Leaks | Sidebar status center row label for DNS leak count. | DNS-Lecks | Fugas de DNS | Fuites DNS | DNSリーク | DNS 누출 | DNS 泄漏 | DNS 洩漏 | yes |
| Task 7 Sidebar Status Center | Active Connections | Sidebar status center row label for the current active connection count. | Aktive Verbindungen | Conexiones activas | Connexions actives | アクティブな接続 | 활성 연결 | 活跃连接 | 作用中連線 | yes |
| Task 7 Sidebar Status Center | Ready | Sidebar status center value when helper is ready. | Bereit | Listo | Prêt | 準備完了 | 준비됨 | 已就绪 | 已就緒 | yes |
| Task 7 Sidebar Status Center | Not Ready | Sidebar status center value when helper is unavailable or needs approval. | Nicht bereit | No listo | Pas prêt | 未準備 | 준비 안 됨 | 未就绪 | 未就緒 | yes |
| Task 7 Sidebar Status Center | On | Sidebar status center value when a service is active. | Ein | Activado | Activé | オン | 켜짐 | 开启 | 開啟 | yes |
| Task 7 Sidebar Status Center | Off | Sidebar status center value when a service is inactive. | Aus | Desactivado | Désactivé | オフ | 꺼짐 | 关闭 | 關閉 | yes |
| Task 7 Sidebar Status Center | Open Packets | Sidebar status center action that switches to the Packets view. | Pakete öffnen | Abrir paquetes | Ouvrir les paquets | パケットを開く | 패킷 열기 | 打开数据包 | 開啟封包 | yes |
