# SPDX-License-Identifier: GPL-2.0-only
"""Version-locked LuCI callers. Keep bundles in upstream, not a second fork."""
from pathlib import Path
import hashlib
import json
import re

JS='root/www/luci-static/resources/openclash/js/'
VIEWS='luasrc/view/openclash/'
FILES={JS+'status.js':4, JS+'config_upload.js':5, JS+'config_edit.js':0,
       VIEWS+'update_config.htm':1,VIEWS+'input_rename.htm':1,
       VIEWS+'status.htm':0,VIEWS+'sub_info_show.htm':0,
       VIEWS+'input_file_name.htm':1,VIEWS+'oix_login.htm':0,
       VIEWS+'config_upload.htm':0,VIEWS+'generate_age.htm':0}
PIN=Path(__file__).resolve().with_name('luci-web-lock.json')


def sha(data):
    return hashlib.sha256(data).hexdigest()


def transform(key,data):
    if key not in FILES:
        raise ValueError('unknown caller')
    name=Path(key).name
    text=data.decode()
    def once(a,b):
        nonlocal text
        if text.count(a)!=1:
            raise ValueError(key+': '+a)
        text=text.replace(a,b)
    # LuCI XHR.post attaches the current session token. Do not include
    # the session token as a literal in the cacheable translated script.
    rule=r'''XHR\.get(?=\('<%=.*?"openclash",\s*"(?:action|switch_config|update_config|add_subscription|set_subinfo_url|rename_file|create_file)"\)%>')'''
    text,hits=re.subn(rule,'XHR.post',text)
    if hits!=FILES[key]:
        raise ValueError((key,hits))
    if name in ('config_edit.js','config_upload.js'):
        field='config_file' if name=='config_upload.js' else 'content'
        opening="        formData.append('"+field+"', "
        once(opening,"        formData.append('token', window.L.env.token);\n"+opening)
    if name=='status.js':
        once("'&v=' + (window.ocPluginVer || '') + '&l='","'&v=' + (window.ocPluginVer || '') + '-ax6r11b&l='")
    if name in ('status.htm','sub_info_show.htm'):
        old='?f='+('status' if name=='status.htm' else 'config_upload')+'&v=@OPENCLASH_VERSION@'
        if text.count(old)!=(1 if name=='status.htm' else 2):
            raise ValueError(key)
        text=text.replace(old,old+'-ax6r11b')
    if name=='oix_login.htm':
        return b'<p>AX6 uses the pinned Meta core. OIX requires a different core. Use an HTTPS subscription.</p>\n'
    if name=='generate_age.htm':
        return b'<p>Encrypted profiles are disabled on this firmware.</p>\n'
    if name=='config_upload.htm':
        # A disabled server action does not prevent an old client from
        # putting key material in the URL. Remove the fields at source.
        start=text.index('<div class="form-group sub-convert-options" id="age-encryption-group">')
        end=text.index('</div>',text.index('id="age-key-error"',start))
        end=text.index('</div>',end+6)+6
        text=text[:start]+'<p>Encrypted profiles are disabled on this firmware.</p>'+text[end:]
    if name=='config_upload.js':
        start=text.index("        var ageGenerateBtn = document.getElementById('age-generate-btn');")
        end=text.index("        document.getElementById('subscribe-headers-add').addEventListener",start)
        text=text[:start]+text[end:]
        for field in ('secret','public'):
            selector="document.getElementById('age-"+field+"-input')"
            once("        "+selector+".value = '';\n","")
            for flag in ('advancedEnable','advFileChecked'):
                once(flag+" ? ("+selector+".value || '') : ''","''")
            # Optional compatibility reads must not consult user input,
            # including after template replacement or a partial page refresh.
            text,count=re.subn(re.escape(selector)+r" \? "+re.escape(selector)+
                               r"\.value(?:\.trim\(\))? : ''","''",text)
            if count!=4:
                raise ValueError((field,count))
            text=text.replace('= '+selector+';', '= null;')
            if selector in text:
                raise ValueError(field)
        # Age was already disabled by the protected core. Never transmit an
        # unsupported secret in a query string, even if the server rejects it.
        age="XHR.get('<%=url(\"admin\", \"services\", \"openclash\", \"add_age_config\")%>', {"
        if text.count(age)!=2:
            raise ValueError(name)
        start=text.index(age)
        end=text.index("            });",start)+len("            });")
        text=text[:start]+"if (ageSecret || agePublic) { this.setFilenameError('Unsupported encrypted profile'); return; }"+text[end:]
        start=text.index(age)
        end=text.index("    },\n\n    // The update call",start)
        text=text[:start]+"""if (ageSecret || agePublic) { this.setFilenameError('Unsupported encrypted profile'); return; }
        if (!url) { self.isProcessing = false; finishSave(); return; }
        self.runSubscription(params);
"""+text[end:]
        # Saving, validating and downloading now form one transaction.
        start=text.index("XHR.post('<%=url(\"admin\", \"services\", \"openclash\", \"update_config\")%>', {")
        end=text.index("                } else {",start)
        text=text[:start]+"""SubPanel.stopTimer();
                    self.isProcessing = false;
                    self.whenStreamSettled(params);
"""+text[end:]
    if name=='update_config.htm':
        once('fs.filename(self:cfgvalue(section)) or "config"',
             'fs.ax6_name(self:cfgvalue(section) or "config", false) or ""')
    if any(x in text for x in ('cal_age_public_key','generate_age_key','add_age_config',
                               'id="age-secret-input"','id="age-public-input"')):
        raise ValueError('unsupported key action')
    return text.encode()


def loaded():
    pins=json.loads(PIN.read_text())
    if set(pins)!=set(FILES):
        raise ValueError('LuCI lock list')
    for row in pins.values():
        if len(row)!=3 or any(not re.fullmatch('[a-f0-9]{64}',h) for h in row):
            raise ValueError('LuCI lock row')
    return pins


def prepare(root):
    rows=[]
    for name,(before,after,_) in loaded().items():
        p=root/name
        if p.resolve()!=p.absolute() or p.stat().st_nlink!=1 or not p.is_file():
            raise ValueError(p)
        data=p.read_bytes()
        if sha(data)!=before:
            raise ValueError(name)
        result=transform(name,data)
        if sha(result)!=after:
            raise ValueError(name)
        rows.append((p,result))
    return rows
