/* "Rebooting..." screen, shared by all pages that restart the device */

/* Uses %s for: boot id, address hint. Defines rebootWait(title), which replaces
 * the page and polls /api/boot until it answers with another boot id, i.e. the
 * device has really restarted. */
#define REBOOT_SCRIPT "\
<script>\
function rebootWait(title){\
history.replaceState(null,'','/');\
document.title='Rebooting...';\
document.body.innerHTML=\"<style>@keyframes spin{to{transform:rotate(360deg)}}</style>\
<div style='position:fixed;top:0;left:0;right:0;bottom:0;display:flex;flex-direction:column;align-items:center;justify-content:center;text-align:center;padding:1.5rem;background:#1a1a2e;color:#e0e0e0;font-family:sans-serif;'>\
<div style='width:64px;height:64px;border:6px solid rgba(0,217,255,0.2);border-top-color:#00d9ff;border-radius:50%%;animation:spin 1s linear infinite;'></div>\
<h1 style='font-size:2rem;color:#00d9ff;margin:1.5rem 0 0.5rem;'>Rebooting...</h1>\
<p id='rbTitle' style='font-size:1.1rem;'></p>\
<p id='rbState' style='color:#888;margin-top:0.5rem;'></p>\
<p id='rbHint' style='display:none;max-width:420px;margin-top:1.5rem;color:#ffc107;'>Not back yet? Check that you are still connected to its network. After a change of mode or address it may have a new IP address.%s</p>\
</div>\";\
document.getElementById('rbTitle').textContent=title;\
var start=Date.now();\
function poll(){\
var s=Math.round((Date.now()-start)/1000);\
document.getElementById('rbState').textContent='This page reloads when the device is back ('+s+' s)';\
if(s>=30)document.getElementById('rbHint').style.display='block';\
var c=new AbortController();\
var t=setTimeout(function(){c.abort();},2000);\
fetch('/api/boot?'+Date.now(),{cache:'no-store',signal:c.signal}).then(function(r){return r.text();}).then(function(id){\
clearTimeout(t);\
if(id!=='%s')location.replace('/');else setTimeout(poll,1000);\
}).catch(function(){clearTimeout(t);setTimeout(poll,1000);});\
}\
poll();\
}\
</script>"

/* Whole page, sent in reply to a form that restarts the device */
#define REBOOT_PAGE_HEAD "<!DOCTYPE html><html><head>\
<meta name='viewport' content='width=device-width, initial-scale=1'>\
<meta charset='UTF-8'>\
<title>Rebooting...</title>\
<link rel='icon' href='data:,'>\
</head><body>"
#define REBOOT_PAGE_TAIL "<script>rebootWait('Settings saved.');</script></body></html>"
#define REBOOT_PAGE_TAIL_PLAIN "<script>rebootWait('');</script></body></html>"

/* The web interface doesn't come back after this one */
#define WEB_DISABLED_PAGE "<!DOCTYPE html><html><head>\
<meta name='viewport' content='width=device-width, initial-scale=1'>\
<title>Web interface disabled</title>\
</head><body style='background:#1a1a2e;color:#e0e0e0;font-family:sans-serif;text-align:center;padding:3rem 1rem;'>\
<h1 style='color:#00d9ff;'>Web interface disabled</h1>\
<p>The device is rebooting. To use this page again, enter <code>web_ui enable</code> on its console.</p>\
</body></html>"
