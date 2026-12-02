#!/usr/bin/env python3
"""WebKitGTK host for Mozilla FxA WebChannel; does not access browser cookies."""
import json, re, sys
try:
    import gi
    gi.require_version("Gtk", "3.0")
    gi.require_version("WebKit2", "4.1")
    from gi.repository import Gtk, WebKit2
except Exception as exc:
    print(f"WebKitGTK Python bindings unavailable: {exc}", file=sys.stderr)
    sys.exit(2)

LOGIN_URL = "https://accounts.firefox.com/?context=fx_desktop_v3&service=sync&action=email"
UA = "Mozilla/5.0 (X11; Linux x86_64; rv:145.0) Gecko/20100101 Firefox/145.0"
HOOK = r"""(function(){
 if(window.__xvpnFxAHooked || location.hostname !== 'accounts.firefox.com') return;
 window.__xvpnFxAHooked = true;
 var last='', lastAt=0;
 function send(e){try{var d=e.detail;if(typeof d==='string')d=JSON.parse(d);if(!d||!d.message)return;
 var p=JSON.stringify(d),n=Date.now();if(p===last&&n-lastAt<80)return;last=p;lastAt=n;
 window.webkit.messageHandlers.xvpnfxa.postMessage(p);}catch(_){}}
 window.addEventListener('WebChannelMessageToChrome',send);
 document.addEventListener('WebChannelMessageToChrome',send);
 window.__xvpnFxAReply=function(id,messageId,command,data){var d={id:id,message:{messageId:messageId,command:command,data:data}};
 window.dispatchEvent(new CustomEvent('WebChannelMessageToContent',{detail:d}));
 document.dispatchEvent(new CustomEvent('WebChannelMessageToContent',{detail:d}));};
})();"""
TOKEN = re.compile(r"^[0-9a-f]{64}$")
class SignIn:
    def __init__(self):
        self.window=Gtk.Window(title="Sign in with Firefox"); self.window.set_default_size(920,720)
        self.window.connect("destroy",self.close)
        self.manager=WebKit2.UserContentManager(); self.manager.register_script_message_handler("xvpnfxa")
        self.manager.connect("script-message-received::xvpnfxa",self.message)
        script=WebKit2.UserScript.new(HOOK,WebKit2.UserContentInjectedFrames.ALL_FRAMES,WebKit2.UserScriptInjectionTime.START,None,None)
        self.manager.add_script(script)
        self.view=WebKit2.WebView.new_with_user_content_manager(self.manager); self.view.set_user_agent(UA)
        self.window.add(self.view); self.token=None; self.email=""; self.seen=0
        self.window.show_all(); self.view.load_uri(LOGIN_URL)
    def close(self,*_): Gtk.main_quit()
    def reply(self,ident,mid,command,data):
        js="window.__xvpnFxAReply(%s,%s,%s,%s);" % tuple(json.dumps(x) for x in (ident,mid,command,data))
        self.view.run_javascript(js,None,None,None)
    def message(self,_manager,result):
        try:
            event=json.loads(result.get_js_value().to_string()); ident=event.get("id"); msg=event.get("message") or {}
            command=msg.get("command"); mid=msg.get("messageId"); data=msg.get("data") or {}
            if not isinstance(ident,str): return
            if command=="fxaccounts:fxa_status": self.reply(ident,mid,command,{"capabilities":{},"signedInUser":None})
            elif command=="fxaccounts:can_link_account": self.reply(ident,mid,command,{"ok":True})
            elif command in ("fxaccounts:login","fxaccounts:oauth_login"):
                token=data.get("sessionToken") or data.get("token"); email=data.get("email") or ""
                if not isinstance(token,str) or not TOKEN.fullmatch(token): return
                if token==self.token: self.seen+=1
                else: self.token,self.email,self.seen=token,email,1
                # FxA reports the same session again after its in-page confirmation step.
                if self.seen>=2 and "@" in self.email:
                    print(json.dumps({"email":self.email,"sessionToken":self.token}),flush=True); Gtk.main_quit()
        except Exception as exc: print(f"WebChannel message error: {exc}",file=sys.stderr)
SignIn(); Gtk.main()
