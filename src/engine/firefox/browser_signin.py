#!/usr/bin/env python3
"""WebKitGTK host for Mozilla's FxA WebChannel sign-in (the Arman VPN browser flow).

Shows accounts.firefox.com as Firefox desktop's sync sign-in. The person handles any code or CAPTCHA in
the page itself; this program only captures the `fxaccounts:login` WebChannel message and prints the
session token as one JSON line on stdout. The Rust side confirms the session, exchanges it for OAuth
tokens and then closes this window.
"""
import json
import re
import sys

try:
    import gi

    gi.require_version("Gtk", "3.0")
    gi.require_version("WebKit2", "4.1")
    from gi.repository import Gtk, WebKit2
except Exception as exc:  # reported to Rust, which shows an actionable message
    print(f"WebKitGTK bindings unavailable: {exc}", file=sys.stderr)
    sys.exit(2)


LOGIN_URL = "https://accounts.firefox.com/?context=fx_desktop_v3&service=sync&action=email"
UA = "Mozilla/5.0 (X11; Linux x86_64; rv:145.0) Gecko/20100101 Firefox/145.0"

# Answer the few WebChannel commands FxA expects from a desktop client, and forward the login message.
HOOK = r"""(function(){
  if(window.__xvpnFxAHooked || location.hostname !== 'accounts.firefox.com') return;
  window.__xvpnFxAHooked = true;
  var last='', lastAt=0;
  function send(e){try{
    var d=e.detail; if(typeof d==='string') d=JSON.parse(d);
    if(!d||!d.message) return;
    var p=JSON.stringify(d), n=Date.now();
    if(p===last && n-lastAt<80) return;
    last=p; lastAt=n;
    window.webkit.messageHandlers.xvpnfxa.postMessage(p);
  }catch(_){}}
  window.addEventListener('WebChannelMessageToChrome', send);
  document.addEventListener('WebChannelMessageToChrome', send);
  window.__xvpnFxAReply=function(id,messageId,command,data){
    var d={id:id,message:{messageId:messageId,command:command,data:data}};
    var ev;
    try{ev=new CustomEvent('WebChannelMessageToContent',{detail:d});}catch(_){ev=document.createEvent('CustomEvent');ev.initCustomEvent('WebChannelMessageToContent',true,true,d);}
    window.dispatchEvent(ev);
    document.dispatchEvent(ev);
  };
})();"""

TOKEN = re.compile(r"^[0-9a-f]{64}$")


class SignIn:
    def __init__(self):
        self.window = Gtk.Window(title="Sign in with Firefox")
        self.window.set_default_size(980, 760)
        self.window.connect("destroy", self.close)

        self.manager = WebKit2.UserContentManager()
        self.manager.register_script_message_handler("xvpnfxa")
        self.manager.connect("script-message-received::xvpnfxa", self.message)
        script = WebKit2.UserScript.new(
            HOOK,
            WebKit2.UserContentInjectedFrames.ALL_FRAMES,
            WebKit2.UserScriptInjectionTime.START,
            None,
            None,
        )
        self.manager.add_script(script)

        self.view = WebKit2.WebView.new_with_user_content_manager(self.manager)
        # WebKit2 4.1 has no WebView.set_user_agent(); the setting lives on Settings.
        settings = WebKit2.Settings.new()
        settings.set_user_agent(UA)
        self.view.set_settings(settings)

        self.window.add(self.view)
        self.reported = False
        self.window.show_all()
        self.view.load_uri(LOGIN_URL)

    def close(self, *_):
        Gtk.main_quit()

    def js(self, script):
        def done(_view, result, _data):
            try:
                self.view.run_javascript_finish(result)
            except Exception:
                pass

        self.view.run_javascript(script, None, done, None)

    def reply(self, ident, mid, command, data):
        script = "window.__xvpnFxAReply(%s,%s,%s,%s);" % tuple(
            json.dumps(x) for x in (ident, mid, command, data)
        )
        self.js(script)

    def message(self, _manager, result):
        try:
            event = json.loads(result.get_js_value().to_string())
            ident = event.get("id")
            msg = event.get("message") or {}
            command = msg.get("command")
            mid = msg.get("messageId")
            data = msg.get("data") or {}
            if not isinstance(ident, str):
                return
            if command == "fxaccounts:fxa_status":
                self.reply(ident, mid, command, {"capabilities": {}, "signedInUser": None})
            elif command == "fxaccounts:can_link_account":
                self.reply(ident, mid, command, {"ok": True})
            elif command in ("fxaccounts:login", "fxaccounts:oauth_login"):
                token = data.get("sessionToken") or data.get("token")
                email = data.get("email") or ""
                if not isinstance(token, str) or not TOKEN.fullmatch(token):
                    return
                if not self.reported:
                    self.reported = True
                    # FxA sends this right after the password, before any code the page still asks for.
                    # Keep the window open; Rust waits for confirmation before ending the sign-in.
                    print(json.dumps({"email": email, "sessionToken": token}), flush=True)
        except Exception as exc:
            print(f"WebChannel message error: {exc}", file=sys.stderr)


SignIn()
Gtk.main()
