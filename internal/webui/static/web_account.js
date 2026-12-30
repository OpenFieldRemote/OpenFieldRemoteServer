// Account views share the verified session and language of the device directory.
// Nothing from history, the login inventory or the email forms is cached.
(() => {
  "use strict";
  const escape = text => String(text ?? "").replace(/[&<>"']/g, c =>
    ({"&":"&amp;", "<":"&lt;", ">":"&gt;", '"':"&quot;", "'":"&#39;"})[c]);
  const icons = {
    screen: '<rect x="3" y="4" width="18" height="13" rx="2"/><path d="M12 17v4m-4 0h8"/>',
    phone: '<rect x="6" y="2" width="12" height="20" rx="3"/><path d="M11 18h2"/>',
    browser: '<rect x="2" y="4" width="20" height="16" rx="2"/><path d="M2 9h20M5 6.5h.1m2.4 0h.1"/>',
    history: '<path d="M3 5v5h5m-5 0a9 9 0 1 1 .6 6M12 7v6l3 2"/>',
    download: '<path d="M12 3v12m-5-5 5 5 5-5M3 16v4h18v-4"/>',
    shield: '<path d="M12 2l8 3v6q0 7-8 11-8-4-8-11V5zM8 11l3 3 5-5"/>',
    mail: '<rect x="2" y="4" width="20" height="16" rx="3"/><path d="M3 6l9 7 9-7"/>',
    copy: '<rect x="8" y="8" width="13" height="13" rx="2"/><path d="M16 5V3H3v13h2"/>'
  };
  const icon = key => '<svg width="21" height="21" viewBox="0 0 24 24" aria-hidden="true">'+icons[key]+'</svg>';

  // Retain the web session by default. The finite choices match Android.
  const keepKey = "openfield.web.backgroundMinutes";
  const minutes = [-1, 0, 1, 5, 15, 30];
  let keep = -1;
  try {
    const value = localStorage.getItem(keepKey);
    if (value && minutes.includes(Number(value))) keep = Number(value);
  } catch {}
  window.webBackgroundMinutes = () => keep;

  window.renderAccountPage = function ({root, path, user, t, go, logout, setLanguage, updateUser, apiFetch, version}) {
    const $ = selector => root.querySelector(selector);
    const i18n = window.openFieldLanguage;
    const locale = i18n.mailLocale();
    const date = value => new Date(value).toLocaleString(i18n.locale(),{dateStyle:"medium",timeStyle:"short"});
    const account = t("账号与安全","Account & security");
    const sessions = t("登录设备","Signed-in devices");
    const changeEmail = t("更换邮箱","Change email");
    const records = t("连接记录","Connection history");
    const cancel = t("取消","Cancel");
    const paths = [
      ["/account", account, "shield"], ["/account/sessions", sessions, "browser"],
      ["/history", records, "history"], ["/download", t("下载客户端","Download apps"), "download"]
    ];
    const shell = content => {
      const menu = paths.map(([href,title,symbol]) =>
        '<a href="'+href+'" data-go '+(path===href?'aria-current="page"':'')+'>'+icon(symbol)+title+'</a>').join("");
      root.innerHTML = '<div class="wa-layout"><nav aria-label="'+account+'">'+menu+'</nav><section>'+content+'</section></div>';
    };
    const status = (text, error=false) => {
      const box = $("#wa-message");
      if (!box) return;
      box.classList.toggle("wa-danger", error);
      box.textContent = text;
    };
    const message = '<div id="wa-message" role="status"></div>';
    async function request(operation, data) {
      const res = await apiFetch("/api/v1/account/"+operation, data ? {
        method:"POST", headers:{"Content-Type":"application/json"}, body:JSON.stringify({...data,...(operation.includes("code") || operation==="email" ? {locale} : {})})
      } : {});
      const result = await res.json();
      if (!res.ok) {
        const wait = result.retryAfter || 60;
        throw new Error(({
          email_taken:t("该邮箱已被使用。","That address is already in use."),
          invalid_name:t("名字应为 1 至 80 个字符。","Enter a name of 1–80 characters."),
          verify_current_email:t("验证已过期，请重新验证原邮箱。","Verify your current email again."),
          invalid_email:t("请输入有效的邮箱。","Enter a valid email address."),
          invalid_code:t("验证码有误，请重试。","Incorrect code. Try again."),
          code_expired:t("验证码已过期，请重新获取。","Code expired. Request a new code."),
          locked:t("验证码已锁定，稍后重试。","Code locked. Try again later."),
          rate_limited:t("请在 {1} 秒后重试。","Try again in {1}s.",wait),
          mail_unavailable:t("邮件服务不可用，请联系管理员。","Email is unavailable. Contact your administrator.")
        })[result.error] || t("操作失败，请刷新后重试。","Action failed. Refresh and retry."));
      }
      return result;
    }
    async function run(fn, button) {
      if (button?.disabled) return;
      if (button) button.disabled = true;
      status("");
      try { await fn(); }
      catch (error) { status(error.message || t("请重试。","Please try again."),true); }
      finally { if (button) button.disabled = false; }
    }
    function click(selector, fn) {
      $(selector)?.addEventListener("click", event => run(fn,event.currentTarget));
    }
    function submit(selector, fn) {
      $(selector).onsubmit = event => {
        event.preventDefault();
        run(fn,event.submitter || event.currentTarget.querySelector("[type=submit]"));
      };
    }
    const edit = (id,label) => '<button type="button" id="'+id+'" class="wa-link">'+label+'</button>';
    const heading = text => '<h1>'+text+'</h1>';
    const signOut = t("退出登录","Sign out");

    function profile() {
      const name = escape(user.displayName);
      const duration = n => n < 0 ? t("始终","Always") : n === 0 ? t("立即断开","Off")
        : n === 1 ? t("1 分钟","1 minute") : t("{1} 分钟","{1} minutes",n);
      shell(heading(account)+'<div class="web-card wa-list">'+
        '<div class="wa-row"><div class="wa-initial">'+escape(Array.from(user.displayName)[0]?.toUpperCase())+'</div>'+
        '<div class="wa-fill"><strong class="wa-title">'+name+'</strong><small>'+escape(user.username)+' · '+escape(user.role)+'</small></div>'+
        edit("wa-edit",t("修改名字","Edit name"))+'</div>'+
        '<form id="wa-name" hidden><label>'+t("协助请求和连接记录中显示的名字","Name shown in assistance requests and history")+
        '<input id="wa-value" maxlength="80" value="'+name+'" required></label><div class="web-actions">'+
        '<button class="web-button primary" type="submit">'+t("保存","Save")+'</button>'+edit("wa-cancel",cancel)+'</div></form>'+
        '<div class="wa-row"><div class="wa-fill"><b>'+t("邮箱","Email")+'</b><small>'+t("登录验证码会发到此邮箱","Sign-in codes go to this address")+
        '</small></div><a href="/account/email" data-go>'+changeEmail+' ›</a></div>'+
        '<div class="wa-row"><div class="wa-fill"><b>'+sessions+'</b><small id="wa-count"></small></div>'+
        '<a href="/account/sessions" data-go>'+t("管理","Manage")+' ›</a></div>'+
        '<div class="wa-row"><label class="wa-fill" for="wa-locale"><b>'+t("语言","Language")+'</b><small>'+t("仅影响这个浏览器","Only for this browser")+'</small></label>'+
        '<select id="wa-locale">'+i18n.options()+'</select></div>'+
        '<div class="wa-row"><label class="wa-fill" for="wa-keep"><b>'+t("切到后台后保持连接","Keep connected in background")+'</b></label>'+
        '<select id="wa-keep">'+minutes.map(n=>'<option value="'+n+'">'+duration(n)+'</option>').join("")+'</select></div>'+
        '<div class="wa-row"><b>'+t("关于","About")+'</b><span>OpenFieldRemote · '+escape(version || "—")+'</span></div></div>'+
        '<div class="wa-row"><button id="wa-logout" class="web-button">'+signOut+'</button></div>'+message);
      $("#wa-locale").value=i18n.choice();
      $("#wa-locale").onchange=e=>setLanguage(e.target.value);
      $("#wa-keep").value=String(keep);
      $("#wa-keep").onchange=e=>{
        keep=Number(e.target.value);
        try { localStorage.setItem(keepKey,String(keep)); } catch {}
      };
      click("#wa-logout",logout);
      click("#wa-edit",()=>{ $("#wa-name").hidden=false; $("#wa-value").select(); });
      click("#wa-cancel",()=>{ $("#wa-name").hidden=true; });
      submit("#wa-name",async()=>{
        const result=await request("name",{name:$("#wa-value").value});
        if (!root.isConnected) return;
        updateUser(result);
        go("/account",true);
      });
      run(async()=>{
        const result=await request("logins");
        $("#wa-count").textContent=t("{1} 个设备已登录","{1} signed in",result.devices.length);
      });
    }

    function verifyMailbox(stage) {
      const next=stage==="email", erase=stage==="erase";
      const title=erase?t("注销账号","Delete account"):changeEmail;
      root.innerHTML='<div class="wa-mail"><a href="/account" data-go>‹ '+account+'</a><form class="web-card" id="wa-mail">'+
        '<div class="wa-row">'+icon(erase?"shield":"mail")+'<h1 class="wa-fill">'+title+'</h1>'+
        (erase?"":'<small>'+t("第 ","Step ")+(next?2:1)+' / 2</small>')+'</div>'+
        (erase?'<div class="web-warning">'+t("这将永久注销账号，撤销全部登录和设备授权。连接审计记录会保留。此操作无法撤销。",
          "This permanently deletes your account, logins and device grants. Audit records are retained. You cannot undo this.")+'</div>':"")+
        '<p>'+(next?t("✓ 已验证当前邮箱","✓ Current email verified"):t("请先验证当前邮箱","Verify your current email"))+' · '+escape(user.username)+'</p>'+
        (next?'<label>'+t("新邮箱","New email")+'<input type="email" id="wa-address" autocomplete="email" maxlength="64" required></label>':"")+
        '<button class="web-button" type="button" id="wa-send">'+t("发送验证码","Send code")+'</button>'+
        '<label>'+t(next?"新邮箱收到的 6 位验证码":"邮箱收到的 6 位验证码","Six-digit email code")+
        '<input class="web-code" id="wa-proof" autocomplete="one-time-code" inputmode="numeric" pattern="[0-9]{6}" required></label>'+
        (next?'<small>'+t("更换后，其他登录会退出，原邮箱会收到通知。","Other sessions will sign out. Your old address will receive a notification.")+'</small>':"")+
        message+'<div class="web-actions"><a class="web-button" data-go href="/account">'+cancel+'</a>'+
        '<button type="submit" class="web-button '+(erase?"wa-delete":"primary")+'">'+(erase?title:next?t("完成","Done"):t("下一步","Next"))+'</button></div></form></div>';
      const proof=$("#wa-proof"), address=$("#wa-address"), send=$("#wa-send");
      const destination=()=>next?{email:address.value.trim()}:{};
      proof.oninput=()=>{proof.value=proof.value.replace(/\D/g,"").slice(0,6)};
      click("#wa-send",async()=>{
        if (next&&!address.reportValidity()) return;
        const data=await request(stage+"-code",destination());
        proof.focus();
        status(t("已发出验证码，10 分钟内有效。","Code sent. It expires in 10 minutes."));
        const until=Date.now()+data.resendAfter*1000;
        const tick=()=>{
          if (!send.isConnected) return;
          const left=Math.ceil((until-Date.now())/1000);
          send.disabled=left>0;
          send.textContent=left>0?t("重新获取（{1} 秒）","Resend ({1}s)",left):t("重新获取","Resend");
          if (left>0) setTimeout(tick,1000);
        };
        setTimeout(tick,0);
      });
      submit("#wa-mail",async()=>{
        const result=await request(stage,{...destination(),code:proof.value});
        if (erase) {
          try {localStorage.removeItem("openfield.web.directory");} catch {}
          location.replace("/login");
          return;
        }
        if (!root.isConnected) return;
        if (!next) return verifyMailbox("email");
        updateUser({username:result.username});
        go("/account",true);
        if (!result.notificationQueued) {
          const box=document.getElementById("web-notice");
          box.textContent=t("邮箱已更换，原邮箱通知未能发出。","Email changed. Notification to the old address failed.");
          box.hidden=false;
        }
      });
    }

    function loginInventory() {
      shell('<div class="wa-row"><h1 class="wa-fill">'+sessions+'</h1>'+
        '<button id="wa-others" class="web-button" disabled>'+t("退出其他全部","Sign out all others")+'</button></div>'+
        '<div class="web-card wa-list" id="wa-logins"></div>'+message+
        '<p>'+t("退出只会让该设备重新登录，不会中断正在进行的远控，也不会从“我的设备”移除电脑。",
          "Signing out requires a new login. Existing remote connections continue and your computers stay in Devices.")+'</p>');
      const others=$("#wa-others");
      async function load(action) {
        if (action&&!confirm(t("确认退出所选登录？","Sign out the selected devices?"))) return;
        const data=await request("logins",action);
        others.disabled=data.devices.length<2;
        $("#wa-logins").innerHTML=data.devices.map((item,i)=>{
          const symbol=/android|安卓/i.test(item.name)?"phone":item.current?"browser":"screen";
          return '<div class="wa-row"><span class="wa-symbol">'+icon(symbol)+'</span><div class="wa-fill"><strong>'+
            escape(item.name || t("未命名客户端","Unnamed client"))+'</strong><small>'+
            (item.current?t("当前浏览器 · 现在","This browser · now"):escape(date(item.lastSeenAt)))+'</small></div>'+
            (item.current?'<span class="web-status">'+t("当前","Current")+'</span>':edit("wa-out-"+i,t("退出","Sign out")))+'</div>';
        }).join("");
        data.devices.forEach((item,i)=>click("#wa-out-"+i,()=>load({id:item.id})));
      }
      others.onclick=()=>run(()=>load({others:true}));
      run(()=>load());
    }

    function historyPage() {
      const labels={
        ended:t("已结束","Ended"), interrupted:t("连接中断","Interrupted"), active:t("进行中","Active"),
        denied:t("被拒绝","Declined"), invalid_code:t("验证码错误","Incorrect code"),
        session_timeout:t("达到时长上限","Time limit"), admin_disconnect:t("管理员断开","Ended by admin"),
        device_revoked:t("设备已移除","Device removed"), host_disconnect:t("被控端断开","Ended by host"),
        viewer_disconnect:t("控制端断开","Ended by viewer"), connection_closed:t("连接关闭","Connection closed"),
        direct:t("直连","Direct"), turn:t("TURN 中转","TURN relay"), webrtc:t("直连","Direct"), p2p:t("直连","Direct"), relay:t("加密中转","Encrypted relay"),
        control:t("键鼠","Control"), screen:t("观看","View"), clipboard:t("剪贴板","Clipboard"),
        terminal:t("终端","Terminal"), files:t("文件","Files")
      };
      const tabs=[["",t("全部","All")],["out",t("我连别人","Outgoing")],["in",t("别人连我","Incoming")],["failed",t("失败","Failed")]];
      root.innerHTML=heading(records)+'<div class="web-tools wa-filters"><div class="web-switch">'+
        tabs.map(([value,label])=>'<button data-filter="'+value+'" aria-pressed="'+(!value)+'">'+label+'</button>').join("")+
        '</div><select id="wa-days" aria-label="'+t("时间范围","Date range")+'">'+[7,30,90,365].map(days=>
          '<option value="'+days+'">'+t("最近 {1} 天","Last {1} days",days)+'</option>').join("")+'</select></div>'+
        '<div class="web-warning" id="wa-warning" hidden>'+t("多次输错协助验证码，可能有人在猜码。建议在被控端刷新验证码。",
          "Repeated incorrect codes may indicate guessing. Refresh the code on the host.")+'</div>'+
        '<div class="web-card wa-list"><div class="wa-record wa-labels">'+[t("时间","Time"),t("对象","Participants"),t("方式","Method"),t("时长","Duration"),t("结果","Result")].map(label=>'<span>'+label+'</span>').join("")+'</div>'+
        '<div id="wa-events"></div></div><button id="wa-more" class="web-button" hidden>'+t("加载更多","Load more")+'</button>'+message+
        '<p>'+t("连接记录不包含画面、键盘输入或文件内容。","Connection logs exclude screen content, keystrokes and file contents.")+'</p>';
      let filter="", cursor=0, serial=0;
      const list=$("#wa-events"),more=$("#wa-more");
      function record(event) {
        const failed=["denied","invalid_code"].includes(event.result);
        const seconds=event.duration ?? Math.max(0,event.end-event.time);
        const duration=event.end || event.result==="active" ? Math.floor(seconds/60)+":"+String(seconds%60).padStart(2,"0") : "—";
        const mode=event.method==="device_trust"?t("同账号","Account"):t("远程协助","Assistance");
        const who=event.outgoing?user.displayName:event.viewer||t("未知设备","Unknown");
        return '<details><summary class="wa-record"><span>'+date(event.time*1000)+'</span><b>'+escape(who)+' → '+escape(event.device)+'</b>'+
          '<span>'+mode+'</span><span>'+duration+'</span><strong class="'+(failed?"wa-danger":"")+'">'+labels[event.result]+'</strong></summary>'+
          '<div class="wa-info">'+t("路径","Route")+' · '+(labels[event.route || event.transport] || "—")+
          (event.routeChanges ? " ("+t("切换 {1} 次","{1} switches",event.routeChanges)+")" : "")+
          (event.route ? "　"+t("流量","Traffic")+" · "+(event.bytes/1048576).toFixed(2)+" MiB" : "")+'　'+t("权限","Permissions")+' · '+
          ((event.permissions || []).map(key=>escape(labels[key]||key)).join(" / ")||"—")+'　'+t("结束原因","End reason")+' · '+(labels[event.reason]||"—")+'</div></details>';
      }
      async function load(append=false) {
        const id=++serial;
        more.hidden=true;
        const result=await request("history?days="+$("#wa-days").value+"&filter="+filter+(append?"&before="+cursor:""));
        if (serial!==id) return;
        if (!append) { list.innerHTML=""; $("#wa-warning").hidden=true; }
        const failures=new Map();
        for (const item of result.events) {
          if (item.result==="invalid_code") {
            const count=(failures.get(item.device)||0)+1;
            failures.set(item.device,count);
            if (count>=3) $("#wa-warning").hidden=false;
          }
        }
        list.insertAdjacentHTML("beforeend",result.events.map(record).join(""));
        if (!list.children.length) list.innerHTML='<div class="wa-empty">'+icon("history")+t("这段时间没有符合条件的连接","No matching connections in this period")+'</div>';
        cursor=result.before;
        more.hidden=!cursor;
      }
      const buttons=root.querySelectorAll("[data-filter]");
      buttons.forEach(button=>button.onclick=()=>{
        buttons.forEach(b=>b.setAttribute("aria-pressed",String(b===button)));
        filter=button.dataset.filter;
        run(()=>load());
      });
      $("#wa-days").onchange=()=>run(()=>load());
      click("#wa-more",()=>load(true));
      run(()=>load());
    }

    function download() {
      root.innerHTML=heading(t("下载开野远程","Download OpenFieldRemote"))+message+'<div id="wa-download"></div>';
      run(async()=>{
        const response=await fetch("/api/v1/clients",{cache:"no-store"});
        if (!response.ok) throw new Error(t("无法获取服务器信息。","Cannot load server details."));
        const info=await response.json();
        const installer=(enabled,href,label)=>enabled?
          '<a class="web-button primary" href="/api/v1/clients/'+href+'" download>'+icon("download")+label+'</a>':
          '<small>'+label+t(" · 暂未提供，请联系管理员。"," · Unavailable. Contact your administrator.")+'</small>';
        const platform=(symbol,title,caption,files)=>
          '<section class="web-card"><span class="wa-symbol">'+icon(symbol)+'</span><h2>'+title+'</h2><p>'+caption+'</p>'+
          '<div class="web-actions">'+files+'</div></section>';
        $("#wa-download").innerHTML='<div class="wa-platforms">'+
          platform("screen","macOS 14+",t("既能控制，也能被控制","Control and share this Mac"),
            installer(info.macOS,"macos",t("Apple 芯片","Apple silicon")+" · .dmg")+
            installer(info.macOSIntel,"macos-intel","Intel · .dmg"))+
          platform("phone","Android 8+",t("用手机或平板电脑控制你的 Mac","Control your Mac from a phone or tablet"),
            installer(info.android,"android",t("下载 .apk","Download .apk")))+'</div>'+
          '<section class="web-card wa-connect">'+(info.fingerprint?'<img alt="'+t("服务器地址与指纹二维码","QR code with server address and fingerprint")+'" src="/api/v1/clients/qr">':"")+
          '<div><h2>'+t("添加这台服务器","Add this server")+'</h2><strong>'+escape(info.origin)+'</strong> · '+escape(info.version)+
          (info.fingerprint?'<p>'+t("在 App 里扫码添加，或手动输入服务器地址。首次连接时，请核对两边的 SHA-256 指纹。","Scan the code in the app or enter the address. Compare the SHA-256 fingerprints before trusting the server.")+
          '</p><div class="wa-print"><code>'+escape(info.fingerprint.match(/.{1,8}/g).join(" "))+'</code><button class="web-button" id="wa-copy">'+icon("copy")+t("复制","Copy")+'</button></div>':
          '<p>'+t("服务器没有提供证书指纹，请联系管理员。","No certificate fingerprint is available. Contact your administrator.")+'</p>')+'</div></section>';
        click("#wa-copy",async()=>{
          await navigator.clipboard.writeText(info.fingerprint);
          $("#wa-copy").textContent=t("已复制","Copied");
        });
      });
    }

    switch(path) {
    case "/account": return profile();
    case "/account/email": return verifyMailbox("current");
    case "/account/sessions": return loginInventory();
    case "/history": return historyPage();
    case "/download": return download();
    default: go("/devices",true);
    }
  };
})();
