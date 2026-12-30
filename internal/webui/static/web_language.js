// The hosted pages use the Mac inline string format. Keep the legacy "en"
// preference and resolve browser language tags in the same order as macOS.
(() => {
  "use strict";
  const key = "openfield.locale";
  const names = {
    "zh-CN":"简体中文", "zh-TW":"繁體中文", en:"English", ja:"日本語",
    ko:"한국어", de:"Deutsch", es:"Español", fr:"Français"
  };
  const columns = ["zh-TW", "ja", "ko", "de", "es", "fr"];
  function supported(tag) {
    const [language, ...parts] = tag.toLowerCase().split(/[-_]/);
    if (language === "zh") {
      const traditional = parts.includes("hant") ||
        (!parts.includes("hans") && parts.some(part => ["tw","hk","mo"].includes(part)));
      return traditional ? "zh-TW" : "zh-CN";
    }
    if (Object.hasOwn(names, language)) return language;
  }
  function normalize(value) {
    if (value === "en-US") return "en";
    return Object.hasOwn(names, value) ? value : "system";
  }
  let preference = "system";
  try { preference = normalize(localStorage.getItem(key)); } catch {}
  function set(value, persist = true) {
    preference = normalize(value);
    if (!persist) return;
    try {
      if (preference === "system") localStorage.removeItem(key);
      else localStorage.setItem(key, preference);
    } catch {} // Still allow switching for this tab when storage is blocked.
  }
  function locale() {
    if (preference !== "system") return preference;
    for (const tag of navigator.languages || []) {
      const match = supported(tag);
      if (match) return match;
    }
    return supported(navigator.language || "") || "en";
  }
  const fileLabels = {
    files: ["文件", "Files"],
    filesDirect: ["直连", "Direct"],
    filesConnecting: ["正在连接…", "Connecting…"],
    filesRelay: ["中转 · 文件限速", "Relay · File rate limit"],
    filesTurn: ["TURN 中转 · 共享限速", "TURN relay · Shared rate limit"],
    filesNoLimit: ["中转 · 文件不限速", "Relay · No file rate cap"],
    filesQuota: ["已超出每月配额", "Monthly quota exceeded"]
  };
  function t(zh, en, ...values) {
    if (en === undefined && Object.hasOwn(fileLabels, zh)) [zh, en] = fileLabels[zh];
    const tag = locale();
    const text = tag === "zh-CN" ? zh : tag === "en" ? en :
      strings[en]?.[columns.indexOf(tag)] ?? (tag === "zh-TW" ? zh : en);
    return values.length ? text.replace(/\{(\d+)\}/g, (_, n) => values[n-1]) : text;
  }
  function options() {
    const system = t("跟随浏览器", "Follow browser");
    return Object.entries({system, ...names}).map(([tag, name]) =>
      `<option value="${tag}">${name}</option>`).join("");
  }
  window.openFieldLanguage = Object.freeze({
    choice: () => preference, set, locale, options, t,
    mailLocale: () => locale().startsWith("zh") ? "zh-CN" : "en-US"
  });
  // Keep the hidden file input and its change listener when reusing the viewer.
  window.localizeWebFiles = function(t, card) {
    const find = selector => card.querySelector(selector);
    find("strong").textContent = t("文件传输", "File transfer");
    find("label[for=file-upload]").firstChild.nodeValue = t("选择文件", "+ Choose files");
    find("#directory-upload").textContent = t("选择目录", "Choose folder");
    find("#files-refresh").textContent = t("刷新", "Refresh") + " Outbox";
    find("#files-download-all").textContent = t("全部加入队列", "Queue all");
    find("#file-cancel").textContent = t("取消当前项", "Cancel current");
    find("#file-queue-clear").textContent = t("清空等待项", "Clear pending");
    find("#file-queue-resume").textContent = t("继续后续任务", "Resume queue");
    if (find("#file-progress").hidden) find("#file-progress-label").textContent = t("等待传输", "Waiting");
    find("p").textContent = t("上传至 Inbox，从 Outbox 下载。每项最多 64 MiB。", "Upload to Inbox and download from Outbox. Up to 64 MiB per item.");
  };
  // The six additional translations follow columns above. Inline only the
  // strings used by W01–W12 so the embedded UI needs no build step.
  const strings = {
    // clients/macos/l10n
    "Input not sent. Try again.": ["輸入未送出，請重試", "入力を送信できませんでした。再試行してください", "입력이 전송되지 않았습니다. 다시 시도하세요.", "Eingabe nicht gesendet. Erneut versuchen.", "No se envió la entrada. Inténtalo de nuevo.", "Saisie non envoyée. Réessayez."],
    "Invalid or reserved shortcut": ["快速鍵無效或已被佔用", "ショートカットが無効か、すでに使用されています", "잘못되었거나 예약된 단축키", "Ungültiger oder reservierter Kurzbefehl", "Atajo no válido o reservado", "Raccourci non valide ou réservé"],
    "Send shortcut": ["傳送組合鍵", "キーの組み合わせを送信", "단축키 보내기", "Kurzbefehl senden", "Enviar atajo", "Envoyer un raccourci"],
    "Account": ["同帳號", "同じアカウント", "동일 계정", "Gleiches Konto", "Cuenta", "Même compte"],
    "Active": ["進行中", "進行中", "진행 중", "Aktiv", "Activa", "En cours"],
    "Admin console": ["伺服器管理後台", "サーバー管理コンソール", "서버 관리 콘솔", "Server-Verwaltung", "Consola de administración", "Console d'administration"],
    "All": ["全部", "すべて", "전체", "Alle", "Todos", "Tous"],
    "Assist": ["協助", "サポート", "지원", "Fernhilfe", "Asistir", "Assistance"],
    "Auto": ["自動", "自動", "자동", "Auto", "Auto", "Auto"],
    "Clipboard": ["剪貼簿", "クリップボード", "클립보드", "Zwischenablage", "Portapapeles", "Presse-papiers"],
    "Close": ["關閉視窗", "ウインドウを閉じる", "닫기", "Schließen", "Cerrar", "Fermer"],
    "Connection closed": ["連線關閉", "接続が閉じられました", "연결 닫힘", "Verbindung geschlossen", "Conexión cerrada", "Connexion fermée"],
    "Connection history": ["連線紀錄", "接続履歴", "연결 기록", "Verbindungsverlauf", "Historial de conexiones", "Historique des connexions"],
    "Control": ["控制", "操作", "제어", "Steuern", "Control", "Contrôle"],
    "Current": ["目前", "現在", "현재", "Aktuell", "Actual", "Actuel"],
    "Declined": ["被拒絕", "拒否されました", "거절됨", "Abgelehnt", "Rechazada", "Refusée"],
    "Device information": ["裝置資訊", "デバイス情報", "기기 정보", "Geräteinformationen", "Información del dispositivo", "Informations sur l'appareil"], // Device info
    "Device removed": ["裝置已移除", "デバイスを削除しました", "기기가 제거됨", "Gerät entfernt", "Dispositivo eliminado", "Appareil retiré"],
    "Direct": ["直連", "直接接続", "직접 연결", "Direkt", "Directa", "Directe"],
    "Disconnect": ["中斷", "切断", "연결 끊기", "Trennen", "Desconectar", "Déconnecter"],
    "Display": ["顯示器", "ディスプレイ", "디스플레이", "Bildschirm", "Pantalla", "Écran"],
    "Done": ["完成", "完了", "완료", "Fertig", "Listo", "Terminé"],
    "Duration": ["時長", "接続時間", "시간", "Dauer", "Duración", "Durée"],
    "Encrypted relay": ["加密中轉", "暗号化リレー", "암호화 중계", "Verschlüsseltes Relay", "Relé cifrado", "Relais chiffré"],
    "End reason": ["結束原因", "終了理由", "종료 사유", "Beendigungsgrund", "Motivo de finalización", "Motif de fin"],
    "End-to-end encryption": ["端對端加密已啟用", "エンドツーエンド暗号化が有効です", "종단 간 암호화됨", "Ende-zu-Ende-verschlüsselt", "Cifrado de extremo a extremo", "Chiffrement de bout en bout"], // End-to-end encrypted
    "Ended": ["已結束", "終了しました", "종료됨", "Beendet", "Finalizada", "Terminée"],
    "Ended by admin": ["管理員中斷", "管理者が切断", "관리자가 종료함", "Vom Administrator beendet", "Finalizada por el administrador", "Terminée par l'administrateur"],
    "Ended by host": ["被控端中斷", "操作される側が切断", "호스트가 종료함", "Vom gesteuerten Gerät beendet", "Finalizada por el anfitrión", "Terminée par l'hôte"],
    "Ended by viewer": ["控制端中斷", "操作する側が切断", "제어 측이 종료함", "Vom steuernden Gerät beendet", "Finalizada por el espectador", "Terminée par le contrôleur"],
    "Establishing a secure connection…": ["建立端對端加密", "エンドツーエンド暗号化を確立中", "종단 간 암호화 설정 중", "Ende-zu-Ende-Verschlüsselung wird aufgebaut", "Estableciendo cifrado de extremo a extremo", "Établissement du chiffrement de bout en bout"], // Establishing end-to-end encryption
    "FPS cap": ["影格速率上限", "フレームレートの上限", "프레임률 제한", "Bildratenlimit", "Límite de fotogramas", "Limite d'images/s"], // Frame rate limit
    "Failed": ["失敗", "失敗", "실패", "Fehlgeschlagen", "Fallida", "Échec"],
    "Files": ["檔案傳輸", "ファイル転送", "파일", "Dateien", "Archivos", "Fichiers"],
    "Full screen": ["全螢幕", "フルスクリーン", "전체 화면", "Vollbild", "Pantalla completa", "Plein écran"],
    "HD": ["高畫質", "高画質", "선명", "Scharf", "Nítida", "HD"], // Clear
    "History": ["連線紀錄", "接続履歴", "연결 기록", "Verbindungsverlauf", "Historial de conexiones", "Historique des connexions"], // Connection history
    "In control": ["正在控制", "操作中", "제어 중", "Steuert", "Controlando", "En contrôle"],
    "In use": ["正在被控", "操作されています", "사용 중", "Wird gesteuert", "En uso", "Contrôlé"],
    "Incoming": ["別人連我", "受信した接続", "수신", "Eingehend", "Entrantes", "Entrantes"],
    "Incorrect code": ["驗證碼錯誤", "コードが正しくありません", "코드가 올바르지 않음", "Falscher Code", "Código incorrecto", "Code incorrect"],
    "Interrupted": ["連線中斷", "接続が中断されました", "중단됨", "Unterbrochen", "Interrumpida", "Interrompue"],
    "Last {1} days": ["最近 {1} 天", "過去 {1} 日間", "최근 {1}일", "Letzte {1} Tage", "Últimos {1} días", "{1} derniers jours"],
    "Load more": ["載入更多", "さらに読み込む", "더 불러오기", "Mehr laden", "Cargar más", "Charger plus"],
    "Manage": ["管理", "管理", "관리", "Verwalten", "Gestionar", "Gérer"],
    "My devices": ["我的裝置", "マイデバイス", "내 기기", "Meine Geräte", "Mis dispositivos", "Mes appareils"],
    "Network": ["網路", "ネットワーク", "네트워크", "Netzwerk", "Red", "Réseau"],
    "Online": ["在線", "オンライン", "온라인", "Online", "En línea", "En ligne"],
    "Outgoing": ["我連別人", "発信した接続", "발신", "Ausgehend", "Salientes", "Sortantes"],
    "Quality": ["畫質", "画質", "화질", "Qualität", "Calidad", "Qualité"],
    "Remote assistance": ["遠端協助", "リモートサポート", "원격 지원", "Fernhilfe", "Asistencia remota", "Assistance à distance"],
    "Route": ["路徑", "経路", "경로", "Verbindungsweg", "Ruta", "Route"],
    "Session fingerprint": ["工作階段指紋", "セッションのフィンガープリント", "세션 지문", "Sitzungs-Fingerabdruck", "Huella de la sesión", "Empreinte de session"],
    "Shortcuts": ["快速鍵", "ショートカット", "단축키", "Kurzbefehle", "Atajos", "Raccourcis"],
    "Smooth": ["流暢", "なめらか", "부드럽게", "Flüssig", "Fluida", "Fluide"],
    "System": ["系統", "システム", "시스템", "System", "Sistema", "Système"],
    "TURN relay": ["TURN 中轉", "TURN リレー", "TURN 중계", "TURN-Relay", "Relé TURN", "Relais TURN"],
    "Terminal": ["終端機", "ターミナル", "터미널", "Terminal", "Terminal", "Terminal"],
    "Time limit": ["達到時長上限", "時間の上限に達しました", "시간 제한에 도달함", "Zeitlimit erreicht", "Límite de tiempo alcanzado", "Durée maximale atteinte"], // Time limit reached
    "Traffic": ["流量", "通信量", "트래픽", "Datenverkehr", "Tráfico", "Trafic"],
    "Unknown": ["未知裝置", "不明なデバイス", "알 수 없음", "Unbekannt", "Desconocido", "Inconnu"],
    "View": ["觀看", "表示", "보기", "Ansehen", "Ver", "Affichage"],
    "Waiting for approval": ["等待對方允許", "相手の許可を待っています", "승인 대기 중", "Warte auf Zustimmung", "Esperando aprobación", "En attente d'accord"],
    "{1} connected": ["{1} 正在連線", "{1} が接続中", "{1} 연결됨", "{1} verbunden", "{1} conectado", "{1} connecté"],
    "{1} is controlling": ["正在被 {1} 控制", "{1} が操作中", "{1}이(가) 제어 중", "Gesteuert von {1}", "Controlado por {1}", "Contrôlé par {1}"], // Controlled by {1}
    // clients/android/src/main/res
    "Enter 1–256 characters on one line.": ["請輸入 1 至 256 個字元，不含換行。", "改行なしで 1〜256 文字を入力してください。", "한 줄로 1–256자를 입력하세요.", "Geben Sie 1–256 Zeichen in einer Zeile ein.", "Escribe de 1 a 256 caracteres en una sola línea.", "Saisissez 1 à 256 caractères sur une seule ligne."], // invalid_text
    "6-digit code": ["6 位驗證碼", "6 桁のコード", "6자리 코드", "6-stelliger Code", "Código de 6 dígitos", "Code à 6 chiffres"], // code_hint
    "Account & security": ["帳號與安全", "アカウントとセキュリティ", "계정 및 보안", "Konto und Sicherheit", "Cuenta y seguridad", "Compte et sécurité"], // account_security
    "App version": ["開野遠端版本", "アプリのバージョン", "앱 버전", "App-Version", "Versión de la app", "Version de l'app"], // app_version
    "Ask your administrator for an invitation.": ["這台伺服器暫不開放此電子郵件註冊，請聯絡管理員邀請。", "このサーバーではこのメールアドレスを登録できません。管理者に招待を依頼してください。", "이 서버는 이 이메일의 가입을 허용하지 않습니다. 관리자에게 초대를 요청하세요.", "Dieser Server ist für diese E-Mail-Adresse nicht offen. Bitten Sie den Administrator um eine Einladung.", "Este servidor no está abierto a este correo. Pide una invitación al administrador.", "Ce serveur n'est pas ouvert à cet e-mail. Demandez une invitation à l'administrateur."], // e_registration_closed
    "Assistance": ["遠端協助", "リモートサポート", "원격 지원", "Fernhilfe", "Asistencia", "Assistance"], // tab_assist
    "Cancel": ["取消", "キャンセル", "취소", "Abbrechen", "Cancelar", "Annuler"], // cancel
    "Change email": ["更換電子郵件", "メールアドレスを変更", "이메일 변경", "E-Mail ändern", "Cambiar correo", "Changer d'e-mail"], // change_email
    "Checking…": ["正在驗證…", "確認中…", "확인 중…", "Wird überprüft…", "Verificando…", "Vérification…"], // verifying
    "Code expired. Request a new code.": ["驗證碼已過期，請重新取得。", "コードの有効期限が切れました。新しいコードを取得してください。", "코드가 만료되었습니다. 새 코드를 요청하세요.", "Dieser Code ist abgelaufen. Fordern Sie einen neuen an.", "Este código ha caducado. Solicita uno nuevo.", "Ce code a expiré. Demandez-en un nouveau."], // e_code_expired
    "Code expired. Request another one.": ["驗證碼已過期，請重新取得。", "コードの有効期限が切れました。新しいコードを取得してください。", "코드가 만료되었습니다. 새 코드를 요청하세요.", "Dieser Code ist abgelaufen. Fordern Sie einen neuen an.", "Este código ha caducado. Solicita uno nuevo.", "Ce code a expiré. Demandez-en un nouveau."], // e_code_expired
    "Connecting…": ["正在連線…", "接続中…", "연결 중…", "Verbinden…", "Conectando…", "Connexion…"], // loading
    "Connection failed. Check the device and access.": ["暫時無法連線，請確認 Mac 在線且已授權你的帳號。", "接続できません。Mac がオンラインで、あなたのアカウントにアクセスを許可しているか確認してください。", "연결할 수 없습니다. Mac이 온라인 상태이고 내 계정에 접근 권한을 허용했는지 확인하세요.", "Verbindung nicht möglich. Prüfen Sie, ob der Mac online ist und Ihrem Konto Zugriff gewährt hat.", "No se puede conectar. Comprueba que el Mac esté en línea y haya dado acceso a tu cuenta.", "Connexion impossible. Vérifiez que le Mac est en ligne et a autorisé votre compte."], // unavailable
    "Ask them to open Remote assistance in OpenFieldRemote and tell you the device code and the code.": ["請對方開啟開野遠端的「遠端協助」，把裝置碼和驗證碼告訴你。", "相手に OpenFieldRemote のリモートサポートを開いてもらい、デバイスコードとコードを教えてもらってください。", "상대방에게 OpenFieldRemote의 원격 지원을 열고 기기 코드와 코드를 알려 달라고 하세요.", "Bitten Sie die Person, in OpenFieldRemote die Fernhilfe zu öffnen und Ihnen den Gerätecode und den Code zu nennen.", "Pide que abra Asistencia remota en OpenFieldRemote y te diga el código de dispositivo y el código.", "Demandez à la personne d'ouvrir Assistance à distance dans OpenFieldRemote et de vous donner le code d'appareil et le code."],
    "Their device code": ["對方裝置碼", "相手のデバイスコード", "상대방 기기 코드", "Gerätecode der Person", "Código de su dispositivo", "Code de son appareil"],
    "9 digits": ["9 位數字", "9 桁の数字", "숫자 9자리", "9 Ziffern", "9 dígitos", "9 chiffres"],
    "This invitation belongs to another server: {1}": ["這個邀請屬於另一台伺服器：{1}", "この招待は別のサーバーのものです：{1}", "이 초대는 다른 서버의 것입니다: {1}", "Diese Einladung gehört zu einem anderen Server: {1}", "Esta invitación pertenece a otro servidor: {1}", "Cette invitation appartient à un autre serveur : {1}"],
    "No device found with these codes. Check the device code and ask for a new code.": ["用這組號碼找不到裝置。請核對裝置碼，並向對方索取新的驗證碼。", "このコードではデバイスが見つかりません。デバイスコードを確認し、新しいコードを教えてもらってください。", "이 코드로 기기를 찾을 수 없습니다. 기기 코드를 확인하고 새 코드를 요청하세요.", "Kein Gerät mit diesen Codes gefunden. Prüfen Sie den Gerätecode und lassen Sie sich einen neuen Code geben.", "No se encuentra ningún dispositivo con estos códigos. Revisa el código de dispositivo y pide un código nuevo.", "Aucun appareil trouvé avec ces codes. Vérifiez le code d'appareil et demandez un nouveau code."],
    "Too many attempts. Ask for a new code.": ["輸錯次數過多，請對方重新整理驗證碼。", "試行回数が多すぎます。新しいコードを教えてもらってください。", "시도 횟수가 너무 많습니다. 새 코드를 요청하세요.", "Zu viele Versuche. Lassen Sie sich einen neuen Code geben.", "Demasiados intentos. Pide un código nuevo.", "Trop de tentatives. Demandez un nouveau code."],
    "Device ID": ["裝置碼", "デバイスコード", "기기 코드", "Gerätecode", "Código de dispositivo", "Code d'appareil"], // device_code
    "Device offline.": ["裝置離線", "デバイスはオフラインです", "기기 오프라인", "Gerät offline", "Dispositivo sin conexión", "Appareil hors ligne"], // device_offline
    "Devices": ["我的裝置", "マイデバイス", "내 기기", "Geräte", "Dispositivos", "Appareils"], // tab_devices
    "Dismiss": ["關閉", "閉じる", "닫기", "Schließen", "Cerrar", "Fermer"], // close
    "Email": ["電子郵件", "メールアドレス", "이메일", "E-Mail", "Correo", "E-mail"], // email
    "Enter a valid email address.": ["電子郵件格式不正確。", "有効なメールアドレスを入力してください。", "올바른 이메일 주소를 입력하세요.", "Geben Sie eine gültige E-Mail-Adresse ein.", "Introduce un correo válido.", "Saisissez une adresse e-mail valide."], // e_invalid_email
    "Exit full screen": ["結束全螢幕", "全画面を終了", "전체 화면 종료", "Vollbild beenden", "Salir de pantalla completa", "Quitter le plein écran"], // exit_fullscreen
    "Got it": ["知道了", "OK", "확인", "OK", "Entendido", "OK"], // got_it
    "Help someone": ["協助別人", "相手を手助けする", "원격 지원하기", "Jemandem helfen", "Ayudar a alguien", "Aider quelqu'un"], // partner
    "Language": ["語言", "言語", "언어", "Sprache", "Idioma", "Langue"], // language
    "Last connection": ["最近連線", "最近の接続", "최근 연결", "Zuletzt verbunden", "Última conexión", "Dernière connexion"], // last_connected
    "Method": ["方式", "モード", "모드", "Modus", "Modo", "Mode"], // mode_label
    "Official service": ["官方服務", "公式サービス", "공식 서비스", "Offizieller Dienst", "Servicio oficial", "Service officiel"], // official_service
    "Offline": ["離線", "オフライン", "오프라인", "Offline", "Sin conexión", "Hors ligne"], // filter_offline
    "OpenFieldRemote": ["開野遠端", "OpenFieldRemote", "OpenFieldRemote", "OpenFieldRemote", "OpenFieldRemote", "OpenFieldRemote"], // app_name
    "Resend": ["重新取得", "コードを再送信", "코드 다시 받기", "Code erneut senden", "Reenviar código", "Renvoyer le code"], // resend
    "Resend ({1}s)": ["重新取得（{1} 秒）", "再送信（{1} 秒）", "다시 받기 ({1}초)", "Erneut senden ({1} s)", "Reenviar ({1} s)", "Renvoyer ({1} s)"], // resend_in
    "Save": ["儲存", "保存", "저장", "Speichern", "Guardar", "Enregistrer"], // save
    "Search": ["搜尋", "検索", "검색", "Suchen", "Buscar", "Rechercher"], // search
    "Server unavailable. Check your connection and retry.": ["網路錯誤，請檢查網路後重試。", "ネットワークエラーです。接続を確認してから再試行してください。", "네트워크 오류입니다. 연결을 확인한 후 다시 시도하세요.", "Netzwerkfehler. Prüfen Sie Ihre Verbindung und versuchen Sie es erneut.", "Error de red. Revisa tu conexión e inténtalo de nuevo.", "Erreur réseau. Vérifiez votre connexion et réessayez."], // c_network
    "Sign out": ["登出", "ログアウト", "로그아웃", "Abmelden", "Cerrar sesión", "Déconnecter"], // sign_out_other
    "Signed-in devices": ["已登入的裝置", "ログイン中のデバイス", "로그인된 기기", "Angemeldete Geräte", "Dispositivos con sesión iniciada", "Appareils connectés"], // signed_in_devices
    "Six-digit email code": ["6 位驗證碼", "6 桁のコード", "6자리 코드", "6-stelliger Code", "Código de 6 dígitos", "Code à 6 chiffres"], // code_hint
    "Too many attempts. Try again later.": ["嘗試次數過多，請稍後再試。", "試行回数が多すぎます。しばらくしてからお試しください。", "시도 횟수가 너무 많습니다. 나중에 다시 시도하세요.", "Zu viele Versuche. Versuchen Sie es später erneut.", "Demasiados intentos. Inténtalo más tarde.", "Trop de tentatives. Réessayez plus tard."], // c_rate
    "Unnamed client": ["未命名裝置", "名前のないクライアント", "이름 없는 클라이언트", "Unbenannter Client", "Cliente sin nombre", "Client sans nom"], // unknown_client
    "View only": ["僅觀看", "表示のみ", "보기 전용", "Nur ansehen", "Solo ver", "Affichage seul"], // view_only
    // locales
    "Connect": ["連線", "接続", "연결", "Verbinden", "Conectar", "Se connecter"], // client.devices.connect
    "Connecting": ["正在建立連線", "接続中", "연결 중", "Verbinden", "Conectando", "Connexion"], // client.session.route.badge.connecting
    "Connection failed": ["連線失敗", "接続できませんでした", "연결 실패", "Verbindung fehlgeschlagen", "Error de conexión", "Échec de la connexion"], // client.session.connect_failed
    "Copied": ["已複製", "コピーしました", "복사됨", "Kopiert", "Copiado", "Copié"], // common.action.copied
    "Copy": ["複製", "コピー", "복사", "Kopieren", "Copiar", "Copier"], // common.action.copy
    "Delete account": ["刪除帳號", "アカウントを削除", "계정 삭제", "Konto löschen", "Eliminar cuenta", "Supprimer le compte"], // macacct.account.erase
    "Direct connection restored and switched back automatically.": ["直連已恢復，已自動切回。", "直接接続が復旧し、自動的に切り替えました。", "직접 연결이 복구되어 자동으로 전환했습니다.", "Direktverbindung wiederhergestellt, automatisch zurückgewechselt.", "Conexión directa restablecida y recuperada automáticamente.", "Connexion directe rétablie, retour automatique en direct."], // client.session.route.reason.p2p_restored
    "Direct is unavailable. Switched to the encrypted relay.": ["直連未成功，畫面和輸入正經由伺服器中轉；伺服器只能看到密文。", "直接接続できなかったため、画面と入力はサーバーを経由して中継されています。サーバーから見えるのは暗号文のみです。", "직접 연결에 실패하여 화면과 입력이 서버를 통해 중계됩니다. 서버는 암호문만 볼 수 있습니다.", "Die Direktverbindung ist fehlgeschlagen, daher werden Bildschirm und Eingaben über den Server weitergeleitet, der nur verschlüsselte Daten sieht.", "La conexión directa no fue posible, así que la pantalla y la entrada pasan por el servidor, que solo ve datos cifrados.", "La connexion directe a échoué : l'écran et les saisies passent par le serveur, qui ne voit que des données chiffrées."], // client.session.route.relay_detail
    "Disconnected": ["你已中斷這次連線。", "接続を切断しました。", "연결을 끊었습니다.", "Sie haben getrennt.", "Te has desconectado.", "Vous vous êtes déconnecté."], // client.session.end_reason.local_disconnect
    "Email changed. Notification to the old address failed.": ["電子郵件已更換，但無法通知原電子郵件。", "メールアドレスは変更されましたが、以前のアドレスに通知を送信できませんでした。", "이메일이 변경되었지만 이전 주소로 알림을 보내지 못했습니다.", "Ihre E-Mail wurde geändert, aber die Benachrichtigung an die alte Adresse konnte nicht gesendet werden.", "Se cambió tu correo, pero no se pudo enviar el aviso a la dirección anterior.", "Votre e-mail a été changé, mais la notification à votre ancienne adresse n'a pas pu être envoyée."], // macacct.account.notification_failed
    "Email is unavailable. Contact your administrator.": ["伺服器暫時無法寄送郵件，請聯絡管理員。", "サーバーが現在メールを送信できません。管理者に連絡してください。", "지금은 서버에서 이메일을 보낼 수 없습니다. 관리자에게 문의하세요.", "Der Server kann gerade keine E-Mails senden. Wenden Sie sich an den Administrator.", "El servidor no puede enviar correos ahora. Contacta con el administrador.", "Le serveur ne peut pas envoyer d'e-mail pour le moment. Contactez l'administrateur."], // client.login.error.mail_unavailable
    "Email unavailable. Contact your administrator.": ["伺服器暫時無法寄送郵件，請聯絡管理員。", "サーバーが現在メールを送信できません。管理者に連絡してください。", "지금은 서버에서 이메일을 보낼 수 없습니다. 관리자에게 문의하세요.", "Der Server kann gerade keine E-Mails senden. Wenden Sie sich an den Administrator.", "El servidor no puede enviar correos ahora. Contacta con el administrador.", "Le serveur ne peut pas envoyer d'e-mail pour le moment. Contactez l'administrateur."], // client.login.error.mail_unavailable
    "Enter a name of 1–80 characters.": ["名稱應為 1 至 80 個字元，不能包含控制字元。", "制御文字を含まない 1〜80 文字で入力してください。", "제어 문자 없이 1–80자로 입력하세요.", "Verwenden Sie 1 bis 80 Zeichen ohne Steuerzeichen.", "Usa de 1 a 80 caracteres sin caracteres de control.", "Utilisez 1 à 80 caractères, sans caractères de contrôle."], // macacct.account.invalid_name
    "Enter the code": ["輸入驗證碼", "コードを入力", "코드 입력", "Code eingeben", "Introduce el código", "Saisir le code"], // client.login.code_title
    "Incorrect access code. Check with the host.": ["驗證碼不正確，請向對方確認後重新輸入。", "コードが正しくありません。相手に確認してから再試行してください。", "코드가 올바르지 않습니다. 상대방에게 확인한 후 다시 시도하세요.", "Falscher Code. Prüfen Sie ihn mit der anderen Person und versuchen Sie es erneut.", "Código incorrecto. Compruébalo con la otra persona e inténtalo de nuevo.", "Code incorrect. Vérifiez-le avec l'autre personne et réessayez."], // client.connect.error.wrong_code
    "Incorrect code. Try again.": ["驗證碼不正確，請重新輸入", "コードが正しくありません。もう一度お試しください。", "코드가 올바르지 않습니다. 다시 시도하세요.", "Falscher Code. Versuchen Sie es erneut.", "Código incorrecto. Inténtalo de nuevo.", "Code incorrect. Réessayez."], // client.login.error.invalid_code_plain
    "Incorrect code. {1} attempts left.": ["驗證碼不正確，還可嘗試 {1} 次", "コードが正しくありません。残り {1} 回です。", "코드가 올바르지 않습니다. {1}회 남았습니다.", "Falscher Code. Noch {1} Versuche.", "Código incorrecto. Te quedan {1} intentos.", "Code incorrect. Encore {1} essais."], // client.login.error.invalid_code
    "Name shown in assistance requests and history": ["顯示在協助請求和連線紀錄裡", "リクエストと接続履歴に表示されます", "요청과 연결 기록에 표시됩니다", "Wird in Anfragen und im Verbindungsverlauf angezeigt", "Se muestra en las solicitudes y en el historial de conexiones", "Affiché dans les demandes et l'historique des connexions"], // macacct.account.name_hint
    "New email": ["輸入新的電子郵件", "新しいメールアドレスを入力", "새 이메일 입력", "Neue E-Mail eingeben", "Introduce el nuevo correo", "Saisissez le nouvel e-mail"], // macacct.account.new_email
    "Next": ["下一步", "次へ", "다음", "Weiter", "Siguiente", "Suivant"], // client.login.next
    "Permissions": ["權限", "権限", "권한", "Berechtigungen", "Permisos", "Autorisations"], // host.activity.column.capabilities
    "Retry": ["重試", "再試行", "다시 시도", "Erneut versuchen", "Reintentar", "Réessayer"], // common.action.retry
    "Search devices": ["搜尋裝置", "デバイスを検索", "기기 검색", "Geräte suchen", "Buscar dispositivos", "Rechercher des appareils"], // client.devices.search
    "Send code": ["傳送驗證碼", "コードを送信", "코드 보내기", "Code senden", "Enviar código", "Envoyer le code"], // macacct.account.send
    "Sent to {1}": ["已傳送到 {1}", "{1} に送信しました", "{1}(으)로 보냈습니다", "Gesendet an {1}", "Enviado a {1}", "Envoyé à {1}"], // client.login.code_sent_to
    "Sign in": ["登入", "ログイン", "로그인", "Anmelden", "Iniciar sesión", "Se connecter"], // client.account.sign_in.submit
    "Sign-in codes go to this address": ["登入新裝置時用這個電子郵件接收驗證碼", "新しいデバイスでのログインコードを受け取ります", "새 기기에서 로그인 코드를 받는 이메일", "Empfängt Anmeldecodes auf neuen Geräten", "Recibe los códigos de inicio de sesión en dispositivos nuevos", "Reçoit les codes de connexion sur les nouveaux appareils"], // macacct.account.email_hint
    "That address is already in use.": ["這個電子郵件已註冊", "このメールアドレスはすでに登録されています。", "이미 등록된 이메일입니다.", "Diese E-Mail-Adresse ist bereits registriert.", "Este correo ya está registrado.", "Cette adresse e-mail est déjà inscrite."], // macacct.account.email_taken
    "The remote session ended": ["遠端連線已結束。", "リモートセッションが終了しました。", "원격 세션이 종료되었습니다.", "Die Fernsitzung wurde beendet.", "La sesión remota ha terminado.", "La session à distance est terminée."], // client.connect.end.ended
    "This account has been disabled.": ["這個帳號已被停用，請聯絡管理員。", "このアカウントは無効になっています。管理者に連絡してください。", "이 계정은 비활성화되었습니다. 관리자에게 문의하세요.", "Dieses Konto wurde deaktiviert. Wenden Sie sich an den Administrator.", "Esta cuenta está desactivada. Contacta con el administrador.", "Ce compte a été désactivé. Contactez l'administrateur."], // client.login.error.account_disabled
    "Too many requests. Retry in {1}s.": ["請求過於頻繁，請 {1} 秒後再試", "リクエストが多すぎます。{1} 秒後にもう一度お試しください。", "요청이 너무 많습니다. {1}초 후에 다시 시도하세요.", "Zu viele Anfragen. Versuchen Sie es in {1} s erneut.", "Demasiadas solicitudes. Inténtalo en {1} s.", "Trop de demandes. Réessayez dans {1} s."], // client.login.error.rate_limited
    "Verification code": ["驗證碼", "確認コード", "인증 코드", "Bestätigungscode", "Código de verificación", "Code de vérification"], // client.account.mfa.code
    "Verify your current email": ["驗證目前的電子郵件", "現在のメールアドレスを確認", "현재 이메일 인증", "Aktuelle E-Mail bestätigen", "Verificar correo actual", "Vérifier l'e-mail actuel"], // macacct.account.verify_current
    "Verify your current email again.": ["驗證已過期，請重新驗證目前的電子郵件。", "確認の有効期限が切れました。現在のメールアドレスをもう一度確認してください。", "인증이 만료되었습니다. 현재 이메일을 다시 인증하세요.", "Bestätigung abgelaufen. Bestätigen Sie Ihre aktuelle E-Mail erneut.", "La verificación caducó. Vuelve a verificar tu correo actual.", "Vérification expirée. Vérifiez à nouveau votre e-mail actuel."], // macacct.account.verify_again
    // Background choices from Android account.xml and macOS.
    "Keep connected in background": ["切到背景後保持連線", "バックグラウンドで接続を維持", "백그라운드에서 연결 유지", "Im Hintergrund verbunden bleiben", "Mantener conectado en segundo plano", "Rester connecté en arrière-plan"],
    "Off": ["立即中斷", "すぐに切断", "바로 끊기", "Aus", "Desactivado", "Désactivé"],
    "1 minute": ["1 分鐘", "1 分", "1분", "1 Minute", "1 minuto", "1 minute"],
    "{1} minutes": ["{1} 分鐘", "{1} 分", "{1}분", "{1} Minuten", "{1} minutos", "{1} minutes"],
    "Always": ["永遠", "常に", "항상", "Immer", "Siempre", "Toujours"],
    "About": ["關於", "情報", "정보", "Über", "Acerca de", "À propos"],
    // File transfers. Shared controls follow native labels.
    "File transfer": ["檔案傳輸", "ファイル転送", "파일 전송", "Dateiübertragung", "Transferencia de archivos", "Transfert de fichiers"],
    "Choose folder": ["選取資料夾", "フォルダを選択", "폴더 선택", "Ordner wählen", "Elegir carpeta", "Choisir un dossier"],
    "Refresh": ["重新整理", "更新", "새로고침", "Aktualisieren", "Actualizar", "Actualiser"],
    "+ Choose files": ["＋ 選擇檔案", "＋ ファイルを選択", "+ 파일 선택", "+ Dateien wählen", "+ Elegir archivos", "+ Choisir des fichiers"],
    "Waiting": ["等待中", "待機中", "대기 중", "Wartet", "En espera", "En attente"],
    "Cancelled": ["已取消", "キャンセル済み", "취소됨", "Abgebrochen", "Cancelado", "Annulé"],
    "Verifying…": ["正在驗證…", "確認中…", "확인 중…", "Wird überprüft…", "Verificando…", "Vérification…"],
    "Transfer queue": ["傳輸佇列", "転送キュー", "전송 대기열", "Übertragungswarteschlange", "Cola de transferencias", "File de transfert"],
    "Unable to download. Refresh the file list.": ["無法下載，請重新整理檔案列表", "ダウンロードできません。ファイル一覧を更新してください", "다운로드할 수 없습니다. 파일 목록을 새로고침하세요.", "Download nicht möglich. Aktualisieren Sie die Dateiliste.", "No se puede descargar. Actualiza la lista de archivos.", "Téléchargement impossible. Actualisez la liste des fichiers."],
    "Verification failed. Retry the transfer.": ["校驗失敗，請重新傳輸", "検証に失敗しました。もう一度転送してください", "검증에 실패했습니다. 전송을 다시 시도하세요.", "Prüfung fehlgeschlagen. Übertragung wiederholen.", "Error de verificación. Repite la transferencia.", "Échec de la vérification. Relancez le transfert."],
    "Relay · File rate limit": ["中轉 · 檔案限速", "リレー · ファイル速度上限", "중계 · 파일 속도 제한", "Relay · Dateiratenlimit", "Relé · Límite para archivos", "Relais · Débit des fichiers limité à"],
    "TURN relay · Shared rate limit": ["TURN 中轉 · 共用限速", "TURN リレー · 共有速度上限", "TURN 중계 · 공유 속도 제한", "TURN-Relay · Gemeinsames Limit", "Relé TURN · Límite compartido", "Relais TURN · Débit partagé limité à"],
    "Relay · No file rate cap": ["中轉 · 檔案不限速", "リレー · ファイル速度制限なし", "중계 · 파일 속도 무제한", "Relay · Unbegrenzte Dateirate", "Relé · Sin límite de velocidad para archivos", "Relais · Débit des fichiers illimité"],
    "Monthly quota exceeded": ["已超出每月配額", "月間上限を超えました", "월 할당량 초과", "Monatskontingent überschritten", "Cuota mensual superada", "Quota mensuel dépassé"],
    "View, control and transfer files as allowed by the host.": ["可依被控端授權觀看、控制和傳輸檔案。", "接続先の許可に応じて、閲覧、操作、ファイル転送ができます。", "호스트의 허용 범위에서 보기, 제어, 파일 전송이 가능합니다.", "Je nach Freigabe können Sie den Bildschirm ansehen, das Gerät steuern und Dateien übertragen.", "Puedes ver la pantalla, controlar el equipo y transferir archivos según los permisos del equipo remoto.", "Vous pouvez voir l’écran, contrôler l’appareil et transférer des fichiers selon les autorisations de l’hôte."],
    "Queue all": ["全部加入佇列", "すべて追加", "모두 대기열에 추가", "Alle einreihen", "Añadir todo a la cola", "Tout mettre en attente"],
    "Cancel current": ["取消目前項目", "現在の転送を中止", "현재 항목 취소", "Aktuellen abbrechen", "Cancelar actual", "Annuler le transfert"],
    "Clear pending": ["清空等待項目", "待機分を消去", "대기 항목 지우기", "Wartende entfernen", "Quitar pendientes", "Vider la file"],
    "Resume queue": ["繼續佇列", "キューを再開", "대기열 재개", "Warteschlange fortsetzen", "Reanudar cola", "Reprendre la file"],
    "Upload to Inbox and download from Outbox. Up to 64 MiB per item.": ["上傳至 Inbox，從 Outbox 下載。每項最多 64 MiB。", "アップロード先は Inbox、ダウンロード元は Outbox です。各項目は最大 64 MiB です。", "Inbox로 업로드하고 Outbox에서 다운로드합니다. 항목당 최대 64 MiB입니다.", "Uploads gehen in die Inbox, Downloads kommen aus der Outbox. Bis zu 64 MiB pro Eintrag.", "Sube a Inbox y descarga desde Outbox. Máximo de 64 MiB por elemento.", "Les envois vont dans Inbox et les téléchargements proviennent d’Outbox. Jusqu’à 64 Mio par élément."],
    "File exceeds 64 MiB": ["檔案超過 64 MiB", "ファイルが 64 MiB を超えています", "파일이 64 MiB를 초과합니다", "Datei größer als 64 MiB", "El archivo supera los 64 MiB", "Le fichier dépasse 64 Mio"],
    "Transfer queue full": ["傳輸佇列已滿", "転送キューがいっぱいです", "전송 대기열이 가득 찼습니다", "Übertragungswarteschlange voll", "Cola de transferencias llena", "File de transfert pleine"],
    "Already queued": ["已在佇列中", "すでにキューにあります", "이미 대기열에 있습니다", "Bereits in der Warteschlange", "Ya está en la cola", "Déjà dans la file"],
    "Folder selection unavailable": ["無法選擇資料夾", "フォルダを選択できません", "폴더를 선택할 수 없습니다", "Ordnerauswahl nicht verfügbar", "No se puede seleccionar una carpeta", "Sélection de dossier indisponible"],
    "Folder access denied": ["資料夾存取遭拒", "フォルダへのアクセスが拒否されました", "폴더 접근이 거부되었습니다", "Zugriff auf Ordner verweigert", "Acceso a la carpeta denegado", "Accès au dossier refusé"],
    "Invalid folder": ["無效的資料夾", "フォルダが無効です", "유효하지 않은 폴더", "Ungültiger Ordner", "Carpeta no válida", "Dossier non valide"],
    "Folder changed. Choose it again.": ["資料夾已變更，請重新選取。", "フォルダが変更されました。選択し直してください。", "폴더가 변경되었습니다. 다시 선택하세요.", "Ordner geändert. Bitte erneut auswählen.", "La carpeta ha cambiado. Vuelve a seleccionarla.", "Le dossier a changé. Sélectionnez-le à nouveau."],
    "Folder exceeds transfer limits": ["資料夾超過傳輸上限", "フォルダが転送上限を超えています", "폴더가 전송 한도를 초과합니다", "Ordner überschreitet die Übertragungslimits", "La carpeta supera los límites de transferencia", "Le dossier dépasse les limites de transfert"],
    "Already in Inbox. Rename and try again.": ["Inbox 已有同名項目，請改名後重試。", "Inbox に同じ名前の項目があります。名前を変更して再試行してください。", "Inbox에 같은 이름의 항목이 있습니다. 이름을 바꾼 후 다시 시도하세요.", "Name in der Inbox bereits vergeben. Umbenennen und erneut versuchen.", "Ya existe en Inbox. Cámbiale el nombre e inténtalo de nuevo.", "Ce nom existe déjà dans Inbox. Renommez l’élément et réessayez."],
    "Remote storage unavailable": ["遠端儲存空間無法使用", "接続先のストレージを使用できません", "원격 저장소를 사용할 수 없습니다", "Entfernter Speicher nicht verfügbar", "Almacenamiento remoto no disponible", "Stockage distant indisponible"],
    "Another transfer is in progress": ["另一項傳輸正在進行", "別の転送が進行中です", "다른 전송이 진행 중입니다", "Andere Übertragung läuft", "Hay otra transferencia en curso", "Un autre transfert est en cours"],
    "Cannot resume transfer": ["無法續傳", "転送を再開できません", "전송을 재개할 수 없습니다", "Fortsetzen der Übertragung nicht möglich", "No se puede reanudar la transferencia", "Impossible de reprendre le transfert"],
    "Browser storage unavailable": ["瀏覽器儲存空間無法使用", "ブラウザのストレージを使用できません", "브라우저 저장소를 사용할 수 없습니다", "Browserspeicher nicht verfügbar", "Almacenamiento del navegador no disponible", "Stockage du navigateur indisponible"],
    "Transfer channel unavailable": ["傳輸通道無法使用", "転送チャネルを使用できません", "전송 채널을 사용할 수 없습니다", "Übertragungskanal nicht verfügbar", "Canal de transferencia no disponible", "Canal de transfert indisponible"],
    "File operation failed": ["檔案操作失敗", "ファイル操作に失敗しました", "파일 작업 실패", "Dateivorgang fehlgeschlagen", "Falló la operación de archivo", "Échec de l’opération sur le fichier"],
    "Queue paused": ["佇列已暫停", "キューは一時停止中です", "대기열 일시 중지됨", "Warteschlange pausiert", "Cola en pausa", "File en pause"],
    "Upload": ["上傳", "アップロード", "업로드", "Hochladen", "Subir", "Envoyer"],
    "Upload folder": ["上傳資料夾", "フォルダをアップロード", "폴더 업로드", "Ordner hochladen", "Subir carpeta", "Envoyer un dossier"],
    "Download ZIP": ["下載 ZIP", "ZIP をダウンロード", "ZIP 다운로드", "ZIP laden", "Descargar ZIP", "Télécharger le ZIP"],
    "In progress": ["進行中", "処理中", "진행 중", "In Bearbeitung", "En curso", "En cours"],
    "Removed": ["已移除", "削除済み", "제거됨", "Entfernt", "Eliminado", "Retiré"],
    "{1} items": ["{1} 項", "{1} 件", "항목 {1}개", "{1} Einträge", "{1} elementos", "{1} éléments"],
    "Loading Outbox…": ["正在讀取 Outbox…", "Outbox を読み込み中…", "Outbox 불러오는 중…", "Outbox wird geladen…", "Cargando Outbox…", "Chargement d’Outbox…"],
    "Outbox is empty": ["Outbox 目前是空的", "Outbox は空です", "Outbox가 비어 있습니다", "Outbox ist leer", "Outbox está vacío", "Outbox est vide"],
    "Folder downloads require a registered device.": ["下載資料夾需要已登記的裝置。", "フォルダのダウンロードには登録済みのデバイスが必要です。", "폴더를 다운로드하려면 등록된 기기가 필요합니다.", "Ordnerdownloads erfordern ein registriertes Gerät.", "Para descargar carpetas se necesita un dispositivo registrado.", "Un appareil enregistré est requis pour télécharger des dossiers."],
    "Waiting for host…": ["正在等待被控端…", "接続先の応答を待っています…", "호스트 대기 중…", "Warten auf Zielgerät…", "Esperando al equipo remoto…", "En attente de l’hôte…"],
    "Preparing folder…": ["正在準備資料夾…", "フォルダを準備中…", "폴더 준비 중…", "Ordner wird vorbereitet…", "Preparando carpeta…", "Préparation du dossier…"],
    "Uploading…": ["正在上傳…", "アップロード中…", "업로드 중…", "Wird hochgeladen…", "Subiendo…", "Envoi en cours…"],
    "Downloading…": ["正在下載…", "ダウンロード中…", "다운로드 중…", "Wird heruntergeladen…", "Descargando…", "Téléchargement en cours…"],
    "Finishing…": ["正在完成…", "完了処理中…", "마무리 중…", "Wird abgeschlossen…", "Finalizando…", "Finalisation…"],
    "Cancelling…": ["正在取消…", "キャンセル中…", "취소 중…", "Wird abgebrochen…", "Cancelando…", "Annulation en cours…"],
    // Browser-specific copy
    "Allow clipboard access or copy and paste manually": ["請允許瀏覽器存取剪貼簿，或手動複製貼上", "クリップボードへのアクセスを許可するか、手動でコピー・貼り付けしてください", "클립보드 접근을 허용하거나 직접 복사하여 붙여넣으세요", "Erlauben Sie den Zugriff auf die Zwischenablage oder kopieren und fügen Sie den Text manuell ein", "Permite el acceso al portapapeles o copia y pega manualmente", "Autorisez l’accès au presse-papiers ou copiez et collez manuellement"],
    "Clipboard action failed": ["剪貼簿操作失敗", "クリップボード操作に失敗しました", "클립보드 작업 실패", "Aktion mit Zwischenablage fehlgeschlagen", "Error al usar el portapapeles", "Échec de l’opération sur le presse-papiers"],
    "Control permission changed": ["控制權限已變更", "操作権限が変更されました", "제어 권한이 변경됨", "Steuerungsberechtigung geändert", "Permiso de control modificado", "Autorisation de contrôle modifiée"],
    "Host accepted the text. Check the app.": ["被控端已接收文字，請在應用程式中確認。", "接続先がテキストを受け付けました。アプリで確認してください。", "호스트가 텍스트를 받았습니다. 앱에서 확인하세요.", "Das Zielgerät hat den Text angenommen. Prüfen Sie die App.", "El equipo remoto aceptó el texto. Comprueba la aplicación.", "L’hôte a accepté le texte. Vérifiez dans l’application."],
    "Host accepted {1}. Check the app.": ["被控端已接收「{1}」，請在應用程式中確認。", "接続先が「{1}」を受け付けました。アプリで確認してください。", "호스트가 {1} 입력을 받았습니다. 앱에서 확인하세요.", "Das Zielgerät hat {1} angenommen. Prüfen Sie die App.", "El equipo remoto aceptó {1}. Comprueba la aplicación.", "L’hôte a accepté {1}. Vérifiez dans l’application."],
    "Invalid input": ["輸入格式無效", "入力形式が無効です", "잘못된 입력", "Ungültige Eingabe", "Entrada no válida", "Saisie non valide"],
    "Local text pasted": ["已貼上本機文字", "ローカルのテキストを貼り付けました", "로컬 텍스트를 붙여넣음", "Lokalen Text eingefügt", "Texto local pegado", "Texte local collé"],
    "No confirmation for {1}": ["未收到「{1}」的確認", "「{1}」の確認応答がありません", "{1} 확인 응답 없음", "Keine Bestätigung für {1}", "Sin confirmación de {1}", "Aucune confirmation pour {1}"],
    "No confirmation. Text kept.": ["未收到確認。已保留文字。", "確認応答がありません。テキストは保持されています。", "응답이 없습니다. 텍스트를 유지합니다.", "Keine Bestätigung. Text beibehalten.", "Sin confirmación. Se ha conservado el texto.", "Aucune confirmation. Texte conservé."],
    "Not authorized": ["未授權", "未許可", "권한 없음", "Nicht autorisiert", "Sin autorización", "Non autorisé"],
    "Reading remote clipboard…": ["正在讀取遠端剪貼簿…", "接続先のクリップボードを読み取り中…", "원격 클립보드 읽는 중…", "Zwischenablage wird ausgelesen…", "Leyendo portapapeles remoto…", "Lecture du presse-papiers distant…"],
    "Release held keys first": ["請先放開按住的按鍵", "先に押しているキーを離してください", "먼저 누르고 있는 키를 놓으세요", "Zuerst gedrückte Tasten loslassen", "Suelta primero las teclas pulsadas", "Relâchez d’abord les touches enfoncées"],
    "Remote clipboard unavailable": ["遠端剪貼簿暫時無法使用", "接続先のクリップボードを利用できません", "원격 클립보드를 사용할 수 없음", "Zwischenablage am Ziel nicht verfügbar", "Portapapeles remoto no disponible", "Presse-papiers distant indisponible"],
    "Remote input queue full": ["遠端輸入佇列已滿", "接続先の入力キューがいっぱいです", "원격 입력 대기열이 가득 참", "Eingabewarteschlange voll", "Cola de entrada remota llena", "File de saisie distante pleine"],
    "Remote input unavailable": ["無法使用遠端輸入", "リモート入力を利用できません", "원격 입력을 사용할 수 없음", "Ferneingabe nicht verfügbar", "Entrada remota no disponible", "Saisie distante indisponible"],
    "Remote screen unavailable": ["遠端畫面無法使用", "接続先の画面を利用できません", "원격 화면을 사용할 수 없음", "Bildschirm am Ziel nicht verfügbar", "Pantalla remota no disponible", "Écran distant indisponible"],
    "Remote text received": ["已讀取遠端文字", "接続先のテキストを受信しました", "원격 텍스트를 받음", "Text vom Zielgerät empfangen", "Texto remoto recibido", "Texte distant reçu"],
    "Send without the clipboard": ["不使用剪貼簿傳送", "クリップボードを使わずに送信", "클립보드 없이 전송", "Ohne Zwischenablage senden", "Enviar sin usar el portapapeles", "Envoyer sans utiliser le presse-papiers"],
    "Switch to control first": ["請先切換到控制模式", "先に操作モードに切り替えてください", "먼저 제어 모드로 전환하세요", "Zuerst zur Steuerung wechseln", "Primero cambia a modo de control", "Passez d’abord en mode contrôle"],
    "Text cleared": ["已清除文字", "テキストを消去しました", "텍스트 지움", "Text gelöscht", "Texto borrado", "Texte effacé"],
    "Text kept": ["已保留文字", "テキストを保持しました", "텍스트 유지", "Text beibehalten", "Texto conservado", "Texte conservé"],
    "Text sent to remote clipboard": ["已傳送文字到遠端剪貼簿", "接続先のクリップボードに送信しました", "원격 클립보드로 텍스트 전송됨", "Text an Zwischenablage am Ziel gesendet", "Texto enviado al portapapeles remoto", "Texte envoyé au presse-papiers distant"],
    "Up to 32 KiB of text without NUL": ["純文字最多 32 KiB，不含空字元", "NUL を含まないテキスト、最大 32 KiB", "NUL을 제외한 최대 32 KiB의 텍스트", "Bis zu 32 KiB Text ohne NUL", "Hasta 32 KiB de texto sin NUL", "Jusqu’à 32 Kio de texte sans NUL"],
    "Waiting for a direct connection…": ["正在等待直連…", "直接接続を待っています…", "직접 연결 대기 중…", "Warten auf Direktverbindung…", "Esperando conexión directa…", "En attente d’une connexion directe…"],
    "Waiting for confirmation…": ["正在等待確認…", "確認を待っています…", "확인 대기 중…", "Warten auf Bestätigung…", "Esperando confirmación…", "En attente de confirmation…"],
    "Waiting for {1}…": ["等待「{1}」的確認…", "「{1}」の確認待ち…", "{1} 확인 대기 중…", "Warten auf {1}…", "Esperando a {1}…", "En attente de {1}…"],
    "Writing remote clipboard…": ["正在寫入遠端剪貼簿…", "接続先のクリップボードに書き込み中…", "원격 클립보드 쓰는 중…", "Zwischenablage wird beschrieben…", "Escribiendo en el portapapeles remoto…", "Écriture dans le presse-papiers distant…"],
    " The server cannot see the screen.": ["伺服器無法查看畫面。", "サーバーは画面を見ることができません。", " 서버는 화면을 볼 수 없습니다.", " Der Server kann den Bildschirm nicht sehen.", " El servidor no puede ver la pantalla.", " Le serveur ne peut pas voir l’écran."],
    " · Unavailable. Contact your administrator.": [" · 暫未提供，請聯絡管理員。", " · 未提供です。管理者にお問い合わせください。", " · 사용할 수 없습니다. 관리자에게 문의하세요.", " · Nicht verfügbar. Kontaktieren Sie den Administrator.", " · No disponible. Contacta al administrador.", " · Indisponible. Contactez l’administrateur."],
    " · {1} min": [" · {1} 分鐘", " · {1} 分", " · {1}분", " · {1} Min.", " · {1} min", " · {1} min"],
    "Account menu": ["帳號選單", "アカウントメニュー", "계정 메뉴", "Kontomenü", "Menú de cuenta", "Menu du compte"],
    "Action failed. Refresh and retry.": ["操作失敗，請重新整理後重試。", "操作に失敗しました。再読み込みしてから再試行してください。", "작업에 실패했습니다. 새로고침 후 다시 시도하세요.", "Aktion fehlgeschlagen. Neu laden und erneut versuchen.", "Error en la operación. Actualiza y vuelve a intentarlo.", "Échec de l’opération. Actualisez et réessayez."],
    "Add this server": ["新增此伺服器", "このサーバーを追加", "이 서버 추가", "Diesen Server hinzufügen", "Añadir este servidor", "Ajouter ce serveur"],
    "After installation, return to this page and open the invitation in the app.": ["安裝後請回到此頁面，在應用程式中開啟邀請。", "インストール後にこのページに戻り、アプリで招待を開いてください。", "설치 후 이 페이지로 돌아와 앱에서 초대를 여세요.", "Kehren Sie nach der Installation hierher zurück und öffnen Sie die Einladung in der App.", "Tras instalarla, vuelve a esta página y abre la invitación en la aplicación.", "Après l’installation, revenez sur cette page et ouvrez l’invitation dans l’application."],
    "Android 8 or later. Help others from your phone.": ["Android 8 及以上。用手機協助別人。", "Android 8 以降。スマートフォンから支援できます。", "Android 8 이상. 휴대전화로 다른 사람을 지원하세요.", "Android 8 oder neuer. Helfen Sie anderen vom Smartphone aus.", "Android 8 o posterior. Ayuda desde el teléfono.", "Android 8 ou version ultérieure. Aidez depuis votre téléphone."],
    "Apple silicon": ["Apple 晶片", "Apple シリコン", "Apple Silicon", "Apple-Chip", "Chip de Apple", "Puce Apple"],
    "Ask for a new link and code.": ["請對方重新傳送新的連結和驗證碼。", "新しいリンクとコードを依頼してください。", "새 링크와 코드를 요청하세요.", "Bitten Sie um einen neuen Link und Code.", "Pide un enlace y un código nuevos.", "Demandez un nouveau lien et un nouveau code."],
    "Ask the sender or server administrator for the installer.": ["安裝包請向邀請你的人或伺服器管理員索取。", "招待者またはサーバー管理者にインストーラを依頼してください。", "초대한 사람이나 서버 관리자에게 설치 파일을 요청하세요.", "Bitten Sie den Absender oder den Serveradministrator um die Installationsdatei.", "Solicita el instalador al remitente o al administrador del servidor.", "Demandez le programme d’installation à l’expéditeur ou à l’administrateur du serveur."],
    "Assist in your browser": ["在瀏覽器中協助", "ブラウザで支援", "브라우저에서 지원", "Im Browser helfen", "Ayudar en el navegador", "Aider dans le navigateur"],
    "Assistance requires HTTPS.": ["遠端協助需要 HTTPS。", "リモート支援には HTTPS が必要です。", "원격 지원에는 HTTPS가 필요합니다.", "Fernhilfe erfordert HTTPS.", "La asistencia requiere HTTPS.", "L’assistance nécessite HTTPS."],
    "Available": ["可連線", "接続可能", "연결 가능", "Verfügbar", "Disponible", "Disponible"],
    "Browser": ["瀏覽器", "ブラウザ", "브라우저", "Browser", "Navegador", "Navigateur"],
    "Cannot load server details.": ["無法取得伺服器資訊。", "サーバー情報を取得できません。", "서버 정보를 불러올 수 없습니다.", "Serverdetails konnten nicht geladen werden.", "No se pueden cargar los datos del servidor.", "Impossible de charger les détails du serveur."],
    "Check that the remote computer is on and running OpenFieldRemote.": ["請確認對方電腦已開機並開啟了開野遠端。", "相手のコンピュータの電源が入り、OpenFieldRemote が起動しているか確認してください。", "상대방 컴퓨터가 켜져 있고 OpenFieldRemote가 실행 중인지 확인하세요.", "Prüfen Sie, ob der andere Computer eingeschaltet ist und OpenFieldRemote läuft.", "Comprueba que el equipo remoto esté encendido y que OpenFieldRemote esté abierto.", "Vérifiez que l’ordinateur distant est allumé et qu’OpenFieldRemote est ouvert."],
    "Check the device ID.": ["請檢查裝置碼。", "デバイスコードを確認してください。", "기기 코드를 확인하세요.", "Prüfen Sie den Gerätecode.", "Comprueba el código de dispositivo.", "Vérifiez le code de l’appareil."],
    "Checking network path.": ["正在確認網路路徑。", "ネットワーク経路を確認中です。", "네트워크 경로 확인 중입니다.", "Netzwerkpfad wird geprüft.", "Comprobando la ruta de red.", "Vérification du chemin réseau."],
    "Clear": ["清空", "消去", "지우기", "Leeren", "Borrar", "Effacer"],
    "Click the screen to control": ["按一下畫面開始控制", "画面をクリックして操作", "화면을 클릭하여 제어", "Zur Steuerung ins Bild klicken", "Haz clic en la pantalla para controlar", "Cliquez sur l’écran pour contrôler"],
    "Click to control": ["按一下開始控制", "クリックして操作", "클릭하여 제어", "Klicken zum Steuern", "Clic para controlar", "Cliquer pour contrôler"],
    "Code locked. Try again later.": ["驗證碼已鎖定，請稍後重試。", "コードがロックされました。後で再試行してください。", "코드가 잠겼습니다. 나중에 다시 시도하세요.", "Code gesperrt. Später erneut versuchen.", "Código bloqueado. Inténtalo más tarde.", "Code verrouillé. Réessayez plus tard."],
    "Code sent. It expires in 10 minutes.": ["驗證碼已發出，10 分鐘內有效。", "コードを送信しました。10分間有効です。", "코드를 보냈습니다. 10분 동안 유효합니다.", "Code gesendet. 10 Minuten gültig.", "Código enviado. Válido durante 10 minutos.", "Code envoyé. Il expire dans 10 minutes."],
    "Connect in browser": ["在瀏覽器中連線", "ブラウザで接続", "브라우저에서 연결", "Im Browser verbinden", "Conectar en el navegador", "Se connecter dans le navigateur"],
    "Connection failed. Check your network and browser security settings.": ["連線失敗，請檢查網路和瀏覽器安全性設定。", "接続できません。ネットワークとブラウザのセキュリティ設定を確認してください。", "연결하지 못했습니다. 네트워크와 브라우저 보안 설정을 확인하세요.", "Verbindung fehlgeschlagen. Prüfen Sie Netzwerk und Sicherheitseinstellungen des Browsers.", "Error de conexión. Comprueba la red y los ajustes de seguridad del navegador.", "Échec de la connexion. Vérifiez le réseau et les paramètres de sécurité du navigateur."],
    "Connection logs exclude screen content, keystrokes and file contents.": ["連線紀錄不含畫面、鍵盤輸入或檔案內容。", "記録に画面、キー入力、ファイルの内容は含まれません。", "연결 기록에는 화면, 키 입력, 파일 내용이 포함되지 않습니다.", "Verbindungsprotokolle enthalten keine Bilder, Tasteneingaben oder Dateiinhalte.", "Los registros no incluyen imágenes, pulsaciones de teclas ni contenido de archivos.", "Les journaux ne contiennent ni images, ni frappes, ni contenu des fichiers."],
    "Consider viewing only.": ["建議使用僅觀看模式。", "閲覧のみをおすすめします。", "보기 전용을 권장합니다.", "Nur ansehen wird empfohlen.", "Se recomienda el modo de solo lectura.", "Le mode consultation est conseillé."],
    "Control and share this Mac": ["控制及共享此 Mac", "Mac を操作または共有", "Mac 제어 및 공유", "Diesen Mac steuern und freigeben", "Controla y comparte este Mac", "Contrôlez et partagez ce Mac"],
    "Control your Mac from a phone or tablet": ["使用手機或平板電腦控制 Mac", "スマートフォンやタブレットから Mac を操作", "휴대전화나 태블릿에서 Mac 제어", "Mac per Smartphone oder Tablet steuern", "Controla el Mac desde el teléfono o la tableta", "Contrôlez votre Mac depuis un téléphone ou une tablette"],
    "Copy local": ["複製到本機", "ローカルにコピー", "로컬에 복사", "Lokal kopieren", "Copiar localmente", "Copier localement"],
    "Date range": ["時間範圍", "期間", "기간", "Zeitraum", "Periodo", "Période"],
    "Device removed or inaccessible.": ["裝置已移除或無法存取。", "デバイスが削除されたかアクセスできません。", "기기가 삭제되었거나 접근할 수 없습니다.", "Gerät entfernt oder kein Zugriff.", "Dispositivo eliminado o sin acceso.", "Appareil supprimé ou inaccessible."],
    "Digit {1}": ["第 {1} 位", "{1} 桁目", "{1}번째 자리", "Ziffer {1}", "Dígito {1}", "Chiffre {1}"],
    "Direct unavailable. Using an encrypted TURN relay.": ["無法直連，正透過 TURN 加密中轉。", "直接接続できないため、暗号化 TURN リレーを使用しています。", "직접 연결할 수 없어 암호화된 TURN 릴레이를 사용합니다.", "Keine direkte Verbindung möglich. Verschlüsseltes TURN-Relay aktiv.", "No hay conexión directa. Se usa un relé TURN cifrado.", "Connexion directe impossible. Utilisation d’un relais TURN chiffré."],
    "Download": ["下載", "ダウンロード", "다운로드", "Download", "Descargar", "Télécharger"],
    "Download .apk": ["下載 .apk", ".apk をダウンロード", ".apk 다운로드", ".apk herunterladen", "Descargar .apk", "Télécharger le .apk"],
    "Download OpenFieldRemote": ["下載開野遠端", "OpenFieldRemote をダウンロード", "OpenFieldRemote 다운로드", "OpenFieldRemote herunterladen", "Descargar OpenFieldRemote", "Télécharger OpenFieldRemote"],
    "Download apps": ["下載應用程式", "アプリのダウンロード", "앱 다운로드", "Apps herunterladen", "Descargar aplicaciones", "Télécharger les applications"],
    "Edit name": ["修改名字", "名前を編集", "이름 수정", "Namen ändern", "Editar nombre", "Modifier le nom"],
    "Encrypted. Waiting for the first frame.": ["已加密，等待第一個畫面。", "暗号化済み。最初のフレームを待っています。", "암호화됨. 첫 프레임을 기다리는 중입니다.", "Verschlüsselt. Warte auf das erste Bild.", "Cifrado. Esperando la primera imagen.", "Connexion chiffrée. En attente de la première image."],
    "Enter all six digits.": ["請輸入完整的 6 位數字。", "6桁すべてを入力してください。", "6자리를 모두 입력하세요.", "Geben Sie alle sechs Ziffern ein.", "Introduce los seis dígitos.", "Saisissez les six chiffres."],
    "Enter the six-digit code. The session starts after approval.": ["輸入對方提供的 6 位驗證碼，待對方確認後開始。", "6桁のコードを入力してください。相手が承認すると開始します。", "6자리 코드를 입력하세요. 상대방이 승인하면 시작됩니다.", "Geben Sie den sechsstelligen Code ein. Die Sitzung beginnt nach der Bestätigung.", "Introduce el código de seis dígitos. La sesión comenzará tras la autorización.", "Saisissez le code à six chiffres. La session commencera après autorisation."],
    "Esc to release": ["按 Esc 釋放", "Esc で解除", "Esc로 해제", "Esc zum Freigeben", "Esc para liberar", "Échap pour libérer"],
    "Expires in about {1} min": ["約 {1} 分鐘後失效", "残り約 {1} 分", "약 {1}분 후 만료", "Noch etwa {1} Min. gültig", "Caduca en unos {1} min", "Expire dans environ {1} min"],
    "Follow browser": ["跟隨瀏覽器", "ブラウザの設定に従う", "브라우저 설정 따르기", "Browsersprache", "Idioma del navegador", "Langue du navigateur"],
    "For safety, this invitation has been cancelled.": ["為了安全，這個邀請已作廢。", "安全のため、この招待は無効になりました。", "보안을 위해 초대가 취소되었습니다.", "Diese Einladung wurde aus Sicherheitsgründen aufgehoben.", "Por seguridad, se ha cancelado la invitación.", "Pour votre sécurité, cette invitation a été annulée."],
    "Get smoother remote control with the Mac or Android app.": ["下載 Mac 或 Android 應用程式，享受更流暢的遠端操控。", "Mac または Android アプリなら、さらにスムーズに操作できます。", "Mac 또는 Android 앱을 사용하면 원격 제어가 더 원활해집니다.", "Die App für Mac oder Android ermöglicht eine flüssigere Fernsteuerung.", "El control remoto es más fluido con la aplicación para Mac o Android.", "Profitez d’un contrôle à distance plus fluide avec l’application Mac ou Android."],
    "Input paused": ["輸入已暫停", "入力を一時停止中", "입력 일시 중지", "Eingabe pausiert", "Entrada en pausa", "Saisie suspendue"],
    "Invitation expired": ["這個邀請已失效", "招待は無効です", "초대 만료", "Einladung abgelaufen", "Invitación caducada", "Invitation expirée"],
    "Invite ID": ["邀請編號", "招待 ID", "초대 ID", "Einladungs-ID", "ID de invitación", "Identifiant d’invitation"],
    "Keep me signed in on this browser": ["在此瀏覽器保持登入", "このブラウザでログイン状態を保持する", "이 브라우저에서 로그인 유지", "In diesem Browser angemeldet bleiben", "Mantener la sesión en este navegador", "Rester connecté dans ce navigateur"],
    "Mouse and keyboard input goes to the other computer. Press Esc to release, hold Esc to exit full screen.": ["鍵盤和滑鼠輸入將傳到對方電腦。按 Esc 釋放，長按 Esc 離開全螢幕。", "キーボードとマウスの入力が相手に送られます。Esc で解除、Esc 長押しで全画面表示を終了します。", "키보드와 마우스 입력이 상대방 컴퓨터로 전송됩니다. Esc를 누르면 해제되고 길게 누르면 전체 화면이 종료됩니다.", "Maus- und Tastatureingaben werden an den anderen Computer gesendet. Esc gibt die Eingabe frei. Halten Sie Esc gedrückt, um den Vollbildmodus zu verlassen.", "El ratón y el teclado controlan el otro equipo. Pulsa Esc para liberarlos o mantenla pulsada para salir de pantalla completa.", "Les actions de la souris et du clavier sont transmises à l’autre ordinateur. Appuyez sur Échap pour les libérer, maintenez Échap pour quitter le plein écran."],
    "Need the app?": ["還沒安裝？", "アプリが必要ですか？", "앱이 필요하신가요?", "App noch nicht installiert?", "¿Necesitas la aplicación?", "Besoin de l’application ?"],
    "New addresses register automatically if allowed. By continuing you accept the user agreement and privacy policy.": ["允許時，新信箱將自動註冊。繼續即表示同意使用者協議與隱私權政策。", "許可されている場合、新しいアドレスは自動登録されます。続行すると利用規約とプライバシーポリシーに同意したことになります。", "허용된 새 주소는 자동으로 가입됩니다. 계속하면 이용약관과 개인정보 처리방침에 동의하게 됩니다.", "Neue Adressen werden, sofern erlaubt, automatisch registriert. Wenn Sie fortfahren, akzeptieren Sie die Nutzungsbedingungen und die Datenschutzerklärung.", "Las direcciones nuevas se registran automáticamente si está permitido. Al continuar, aceptas las condiciones de uso y la política de privacidad.", "Les nouvelles adresses autorisées sont inscrites automatiquement. En continuant, vous acceptez les conditions d’utilisation et la politique de confidentialité."],
    "No certificate fingerprint is available. Contact your administrator.": ["伺服器未提供憑證指紋，請聯絡管理員。", "証明書の指紋がありません。管理者にお問い合わせください。", "인증서 지문이 없습니다. 관리자에게 문의하세요.", "Kein Zertifikatsfingerabdruck verfügbar. Kontaktieren Sie den Administrator.", "No hay huella del certificado. Contacta al administrador.", "Aucune empreinte de certificat disponible. Contactez l’administrateur."],
    "No devices yet. Sign in on a Mac and enable sharing to add it here.": ["尚無裝置。請在 Mac 上登入同一帳號並開啟共享。", "デバイスはまだありません。Mac で同じアカウントにログインし、共有をオンにしてください。", "기기가 없습니다. Mac에서 같은 계정으로 로그인하고 공유를 켜세요.", "Noch keine Geräte. Melden Sie sich auf einem Mac mit demselben Konto an und aktivieren Sie die Freigabe.", "Aún no hay dispositivos. Inicia sesión con la misma cuenta en un Mac y activa el uso compartido.", "Aucun appareil. Connectez-vous au même compte sur un Mac et activez le partage."],
    "No matching connections in this period": ["這段時間沒有符合的連線", "この期間に該当する接続はありません", "이 기간에 일치하는 연결이 없습니다", "Keine passenden Verbindungen in diesem Zeitraum", "No hay conexiones en este periodo", "Aucune connexion pour cette période"],
    "No matching devices": ["找不到符合的裝置", "一致するデバイスがありません", "일치하는 기기가 없습니다", "Keine passenden Geräte", "No hay dispositivos coincidentes", "Aucun appareil correspondant"],
    "Nothing happened? Install the app or assist in your browser.": ["沒有反應？請安裝應用程式或直接在瀏覽器中協助。", "反応がありませんか？アプリをインストールするか、ブラウザで支援してください。", "반응이 없나요? 앱을 설치하거나 브라우저에서 지원하세요.", "Keine Reaktion? Installieren Sie die App oder helfen Sie im Browser.", "¿No ocurre nada? Instala la aplicación o presta asistencia en el navegador.", "Rien ne se passe ? Installez l’application ou utilisez le navigateur."],
    "Phones and tablets": ["手機和平板", "スマートフォンとタブレット", "휴대폰 및 태블릿", "Smartphones und Tablets", "Teléfonos y tabletas", "Téléphones et tablettes"],
    "Only for this browser": ["只影響此瀏覽器", "このブラウザのみ", "이 브라우저만", "Nur in diesem Browser", "Solo en este navegador", "Uniquement dans ce navigateur"],
    "Open in app": ["使用應用程式開啟", "アプリで開く", "앱에서 열기", "In App öffnen", "Abrir en la aplicación", "Ouvrir dans l’application"],
    "Open this invitation in the app. You can view and control the computer after approval.": ["用應用程式開啟邀請。對方同意後即可查看和控制對方的電腦。", "アプリで招待を開いてください。承認後に相手のコンピュータを表示・操作できます。", "앱에서 초대를 여세요. 승인 후 상대방의 컴퓨터를 보고 제어할 수 있습니다.", "Öffnen Sie die Einladung in der App. Nach der Zustimmung können Sie den Computer sehen und steuern.", "Abre la invitación en la aplicación. Tras la autorización, podrás ver y controlar el equipo.", "Ouvrez l’invitation dans l’application. Une fois l’accès autorisé, vous pourrez voir et contrôler l’ordinateur."],
    "Other sessions will sign out. Your old address will receive a notification.": ["更換後，其他登入會登出，舊信箱會收到通知。", "他の端末はログアウトし、変更前のアドレスに通知されます。", "다른 기기에서 로그아웃되고 이전 주소로 알림이 전송됩니다.", "Andere Geräte werden abgemeldet. Ihre bisherige Adresse erhält eine Nachricht.", "Las demás sesiones se cerrarán. Recibirás una notificación en la dirección anterior.", "Les autres sessions seront fermées. Une notification sera envoyée à l’ancienne adresse."],
    "Participants": ["參與者", "参加者", "참여자", "Teilnehmer", "Participantes", "Participants"],
    "Paste local": ["貼上本機", "ローカルから貼り付け", "로컬에서 붙여넣기", "Lokal einfügen", "Pegar localmente", "Coller localement"],
    "Picture": ["畫面", "画面", "화면", "Bild", "Imagen", "Image"],
    "Please try again.": ["請重試。", "再試行してください。", "다시 시도하세요.", "Bitte erneut versuchen.", "Vuelve a intentarlo.", "Réessayez."],
    "QR code with server address and fingerprint": ["含伺服器位址和指紋的 QR 碼", "サーバーアドレスと指紋の QR コード", "서버 주소 및 지문이 포함된 QR 코드", "QR-Code mit Serveradresse und Fingerabdruck", "Código QR con dirección y huella del servidor", "Code QR avec adresse et empreinte du serveur"],
    "Read remote": ["讀取遠端", "リモートから読み込み", "원격에서 읽기", "Vom Ziel lesen", "Leer del equipo remoto", "Lire à distance"],
    "Received ": ["已接收 ", "受信 ", "수신 ", "Empfangen ", "Recibido ", "Reçu "],
    "Remote access requires HTTPS. Open the secure address.": ["遠端存取需要 HTTPS，請使用安全網址。", "リモートアクセスには HTTPS が必要です。安全なアドレスを開いてください。", "원격 접속에는 HTTPS가 필요합니다. 보안 주소로 여세요.", "Fernzugriff erfordert HTTPS. Öffnen Sie die sichere Adresse.", "El acceso remoto requiere HTTPS. Abre la dirección segura.", "L’accès à distance nécessite HTTPS. Ouvrez l’adresse sécurisée."],
    "Repeated incorrect codes may indicate guessing. Refresh the code on the host.": ["多次輸錯驗證碼，可能有人在猜碼。請在被控端重新整理驗證碼。", "コードの誤入力が続いています。推測されている可能性があります。接続先でコードを更新してください。", "코드 오류가 반복됩니다. 누군가 코드를 추측하고 있을 수 있으니 호스트에서 코드를 갱신하세요.", "Wiederholt falsche Codes könnten auf Rateversuche hinweisen. Erneuern Sie den Code am Zielgerät.", "Los errores repetidos pueden indicar intentos de adivinar el código. Renuévalo en el equipo remoto.", "Des erreurs répétées peuvent indiquer des tentatives de deviner le code. Renouvelez-le sur l’hôte."],
    "Result": ["結果", "結果", "결과", "Ergebnis", "Resultado", "Résultat"],
    "Scan the code in the app or enter the address. Compare the SHA-256 fingerprints before trusting the server.": ["在應用程式中掃碼或輸入位址。信任伺服器前，請比對 SHA-256 指紋。", "アプリでコードをスキャンするかアドレスを入力してください。信頼する前に SHA-256 指紋を照合してください。", "앱에서 코드를 스캔하거나 주소를 입력하세요. 서버를 신뢰하기 전에 SHA-256 지문을 비교하세요.", "Scannen Sie den Code in der App oder geben Sie die Adresse ein. Vergleichen Sie vor dem Vertrauen die SHA-256-Fingerabdrücke.", "Escanea el código en la aplicación o escribe la dirección. Compara las huellas SHA-256 antes de confiar en el servidor.", "Scannez le code dans l’application ou saisissez l’adresse. Comparez les empreintes SHA-256 avant de faire confiance au serveur."],
    "Screen and input are encrypted end to end.": ["畫面與操作皆採端對端加密。", "画面と入力はエンドツーエンドで暗号化されています。", "화면과 입력은 종단 간 암호화됩니다.", "Bild und Eingaben sind Ende-zu-Ende-verschlüsselt.", "La pantalla y la entrada se cifran de extremo a extremo.", "L’écran et les commandes sont chiffrés de bout en bout."],
    "Send text": ["傳送文字", "テキストを送信", "텍스트 보내기", "Text senden", "Enviar texto", "Envoyer le texte"],
    "Send to remote": ["傳送到遠端", "リモートに送信", "원격으로 전송", "An Ziel senden", "Enviar al equipo remoto", "Envoyer à distance"],
    "Session": ["工作階段", "セッション", "세션", "Sitzung", "Sesión", "Session"],
    "Session panel": ["工作階段面板", "セッションパネル", "세션 패널", "Sitzungsbereich", "Panel de sesión", "Panneau de session"],
    "Sign in or sign up": ["登入或註冊", "ログインまたは登録", "로그인 또는 가입", "Anmelden oder registrieren", "Iniciar sesión o registrarse", "Connexion ou inscription"],
    "Sign out all others": ["登出其他全部", "他の端末からログアウト", "다른 기기 모두 로그아웃", "Alle anderen abmelden", "Cerrar las demás sesiones", "Déconnecter les autres appareils"],
    "Sign out the selected devices?": ["確定要登出所選裝置？", "選択したデバイスからログアウトしますか？", "선택한 기기에서 로그아웃할까요?", "Ausgewählte Geräte abmelden?", "¿Cerrar sesión en los dispositivos seleccionados?", "Déconnecter les appareils sélectionnés ?"],
    "Signing out requires a new login. Existing remote connections continue and your computers stay in Devices.": ["登出後需要重新登入。現有的遠端連線會繼續，電腦仍會顯示在裝置清單。", "再ログインが必要になります。リモート接続は継続し、デバイス一覧からは削除されません。", "다시 로그인해야 합니다. 원격 연결은 유지되며 컴퓨터는 기기 목록에 남습니다.", "Eine neue Anmeldung ist erforderlich. Fernverbindungen bleiben bestehen und Ihre Computer bleiben in der Geräteliste.", "Tendrás que iniciar sesión de nuevo. Las conexiones remotas se mantienen y los equipos siguen en Dispositivos.", "Une nouvelle connexion sera requise. Les connexions à distance sont maintenues et les ordinateurs restent dans la liste."],
    "Step ": ["步驟 ", "ステップ ", "단계 ", "Schritt ", "Paso ", "Étape "],
    "Text clipboard": ["文字剪貼簿", "テキストのクリップボード", "텍스트 클립보드", "Textzwischenablage", "Portapapeles de texto", "Presse-papiers texte"],
    "Text to send": ["要傳送的文字", "送信するテキスト", "보낼 텍스트", "Zu sendender Text", "Texto para enviar", "Texte à envoyer"],
    "The host requires an encrypted relay.": ["被控端要求使用加密中轉。", "接続先は暗号化リレーを要求しています。", "호스트에 암호화된 릴레이가 필요합니다.", "Das Zielgerät verlangt ein verschlüsseltes Relay.", "El equipo remoto requiere un relé cifrado.", "L’hôte exige un relais chiffré."],
    "The invitation may have expired, been used or been refreshed.": ["邀請可能已過期、已被使用或已更新。", "招待の期限が切れたか、使用済みまたは更新済みの可能性があります。", "초대가 만료되었거나 이미 사용 또는 갱신되었을 수 있습니다.", "Die Einladung ist möglicherweise abgelaufen, bereits verwendet oder erneuert worden.", "La invitación puede haber caducado, haberse usado o haberse renovado.", "L’invitation a peut-être expiré, été utilisée ou été renouvelée."],
    "Their device": ["對方裝置", "相手のデバイス", "상대방 기기", "Zielgerät", "Dispositivo remoto", "Appareil distant"],
    "This browser · now": ["目前瀏覽器 · 現在", "このブラウザ · 現在", "이 브라우저 · 지금", "Dieser Browser · jetzt", "Este navegador · ahora", "Ce navigateur · maintenant"],
    "This invitation expired. Ask an administrator to send a new one.": ["邀請已過期，請管理員重新邀請。", "招待の期限が切れました。管理者に再送を依頼してください。", "초대가 만료되었습니다. 관리자에게 재전송을 요청하세요.", "Einladung abgelaufen. Bitten Sie den Administrator um eine neue.", "La invitación caducó. Pide otra al administrador.", "Invitation expirée. Demandez une nouvelle invitation à l’administrateur."],
    "This permanently deletes your account, logins and device grants. Audit records are retained. You cannot undo this.": ["這會永久刪除帳號、撤銷所有登入和裝置授權。將保留稽核紀錄。此動作無法復原。", "アカウント、ログイン、デバイスの権限が完全に削除されます。監査記録は保持されます。元に戻せません。", "계정과 모든 로그인 및 기기 권한이 영구 삭제됩니다. 감사 기록은 유지됩니다. 이 작업은 취소할 수 없습니다.", "Konto, Anmeldungen und Geräteberechtigungen werden endgültig gelöscht. Prüfprotokolle bleiben erhalten. Dies kann nicht rückgängig gemacht werden.", "Se eliminarán la cuenta, los inicios de sesión y los permisos de dispositivos. Se conservarán los registros de auditoría. Esta acción es irreversible.", "Le compte, les connexions et les autorisations seront définitivement supprimés. Les journaux d’audit seront conservés. Cette action est irréversible."],
    "Time": ["時間", "日時", "시간", "Zeit", "Hora", "Heure"],
    "To receive assistance, install OpenFieldRemote on your Mac.": ["若要接受協助，請在 Mac 上安裝開野遠端。", "支援を受けるには Mac に OpenFieldRemote をインストールしてください。", "지원을 받으려면 Mac에 OpenFieldRemote를 설치하세요.", "Installieren Sie OpenFieldRemote auf Ihrem Mac, um Hilfe zu erhalten.", "Instala OpenFieldRemote en el Mac para recibir ayuda.", "Pour recevoir de l’aide, installez OpenFieldRemote sur votre Mac."],
    "Too many attempts": ["嘗試太頻繁", "試行回数が多すぎます", "시도 횟수 초과", "Zu viele Versuche", "Demasiados intentos", "Trop de tentatives"],
    "Too many wrong codes": ["驗證碼錯誤次數過多", "コードの誤入力が上限に達しました", "코드 입력 오류 횟수 초과", "Zu viele falsche Codes", "Demasiados códigos incorrectos", "Trop de codes incorrects"],
    "Try again in {1}s.": ["請在 {1} 秒後重試。", "{1} 秒後に再試行してください。", "{1}초 후에 다시 시도하세요.", "In {1} s erneut versuchen.", "Vuelve a intentarlo en {1} s.", "Réessayez dans {1} s."],
    "Type text": ["輸入文字", "テキスト入力", "텍스트 입력", "Text eingeben", "Escribir texto", "Saisir du texte"],
    "Up to 32 KiB": ["最多 32 KiB", "最大 32 KiB", "최대 32 KiB", "Bis zu 32 KiB", "Hasta 32 KiB", "Jusqu’à 32 Kio"],
    "Using the encrypted relay while checking direct connectivity.": ["嘗試直連時使用加密中轉。", "直接接続の確認中は暗号化リレーを使用します。", "직접 연결 확인 중에는 암호화된 릴레이를 사용합니다.", "Während der Prüfung der Direktverbindung wird ein verschlüsseltes Relay genutzt.", "Se usa un relé cifrado mientras se comprueba la conexión directa.", "Un relais chiffré est utilisé pendant la vérification de la connexion directe."],
    "Valid for 10 minutes. Uncheck on shared computers.": ["驗證碼 10 分鐘內有效。公用電腦請取消勾選。", "有効期限は10分です。共有端末ではチェックを外してください。", "10분 동안 유효합니다. 공용 컴퓨터에서는 선택을 해제하세요.", "10 Minuten gültig. Auf gemeinsam genutzten Geräten deaktivieren.", "Válido durante 10 minutos. Desmarca la casilla en equipos compartidos.", "Valable 10 minutes. Décochez cette case sur un ordinateur partagé."],
    "Wait a few minutes and try again.": ["請過幾分鐘再試。", "数分後に再試行してください。", "몇 분 후에 다시 시도하세요.", "Versuchen Sie es in einigen Minuten erneut.", "Espera unos minutos y vuelve a intentarlo.", "Attendez quelques minutes et réessayez."],
    "You're invited to help remotely": ["有人邀請你遠端協助", "リモート支援の招待が届いています", "원격 지원 요청이 왔습니다", "Einladung zur Fernhilfe", "Te han invitado a prestar asistencia remota", "Vous êtes invité à apporter votre aide à distance"],
    "Your devices are connected directly with encryption.": ["兩台裝置已建立加密直連。", "デバイスは暗号化された直接接続を使用しています。", "기기가 암호화된 직접 연결을 사용 중입니다.", "Die Geräte sind direkt und verschlüsselt verbunden.", "Los dispositivos tienen una conexión directa cifrada.", "Les appareils utilisent une connexion directe chiffrée."],
    "Your session changed. Try again.": ["登入狀態已變更，請重試。", "ログイン状態が変わりました。再試行してください。", "로그인 상태가 변경되었습니다. 다시 시도하세요.", "Anmeldung geändert. Bitte erneut versuchen.", "La sesión ha cambiado. Vuelve a intentarlo.", "La session a changé. Réessayez."],
    "macOS 14 or later, Apple silicon. Give or receive help.": ["macOS 14 及以上，Apple 晶片。提供或接受協助。", "macOS 14 以降、Apple シリコン。支援の提供と依頼が可能です。", "macOS 14 이상, Apple Silicon. 도움을 주고받을 수 있습니다.", "macOS 14 oder neuer, Apple-Chip. Hilfe geben oder erhalten.", "macOS 14 o posterior con chip de Apple. Presta o recibe ayuda.", "macOS 14 ou version ultérieure, puce Apple. Offrez ou recevez de l’aide."],
    "{1} online · {2} offline": ["線上 {1} · 離線 {2}", "オンライン {1} · オフライン {2}", "온라인 {1} · 오프라인 {2}", "{1} online · {2} offline", "{1} en línea · {2} sin conexión", "{1} en ligne · {2} hors ligne"],
    "{1} signed in": ["{1} 個裝置已登入", "{1} 台でログイン中", "기기 {1}대 로그인 중", "{1} angemeldet", "{1} con sesión iniciada", "{1} appareils connectés"],
    "{1} switches": ["切換 {1} 次", "切り替え {1} 回", "전환 {1}회", "{1} Wechsel", "{1} cambios", "{1} changements"],
    "✓ Current email verified": ["✓ 已驗證目前信箱", "✓ 現在のメールアドレスを確認済み", "✓ 현재 이메일 확인됨", "✓ Aktuelle E-Mail bestätigt", "✓ Correo actual verificado", "✓ Adresse actuelle vérifiée"],
    // Pointer controls from Android remote.xml and browser lock prompts.
    "Trackpad": ["觸控板", "トラックパッド", "트랙패드", "Trackpad", "Panel táctil", "Pavé tactile"],
    "Touchscreen": ["觸控螢幕", "タッチスクリーン", "터치스크린", "Touchscreen", "Pantalla táctil", "Écran tactile"],
    "Left click": ["左鍵", "左クリック", "왼쪽 클릭", "Linksklick", "Clic izquierdo", "Clic gauche"],
    "Right click": ["右鍵", "右クリック", "오른쪽 클릭", "Rechtsklick", "Clic derecho", "Clic droit"],
    "Pointer mode": ["滑鼠模式", "ポインタモード", "포인터 모드", "Zeigermodus", "Modo de puntero", "Mode pointeur"],
    "Lock pointer": ["鎖定滑鼠", "ポインタをロック", "포인터 잠금", "Mauszeiger sperren", "Bloquear puntero", "Verrouiller le pointeur"],
    "Pointer lock unavailable. Use the screen directly.": ["無法鎖定滑鼠，仍可直接操作畫面。", "ポインタをロックできません。画面上で直接操作してください。", "포인터를 잠글 수 없습니다. 화면에서 직접 조작하세요.", "Mauszeigersperre nicht verfügbar. Direkt im Bild steuern.", "No se puede bloquear el puntero. Usa la pantalla directamente.", "Pointeur non verrouillé. Utilisez directement l’écran."],
  };
})();
