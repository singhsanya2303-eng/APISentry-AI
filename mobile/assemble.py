"""Generate only offline Studio and hosted login pages. No local config is packaged."""
from pathlib import Path
import xml.etree.ElementTree as ET
from tempfile import TemporaryDirectory
import sys,json,time
root=Path(__file__).resolve().parent
sys.path.insert(0,str(root.parent/'studio'))
from build_preview import synthetic,Monitor
assets=root/'out/assets'
assets.mkdir(parents=True,exist_ok=True)
prefix='{http://schemas.android.com/apk/res/android}'
mark='<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 108 108" aria-hidden="true">'
for path in ET.parse(root/'res/drawable/mark.xml').getroot():
    mark+='<path fill="'+path.get(prefix+'fillColor')+'" d="'+path.get(prefix+'pathData')+'"/>'
mark+='</svg>'
(root/'out/icon.svg').write_text(mark.replace('aria-hidden="true">','width="512" height="512"><rect width="108" height="108" rx="24" fill="#091622"/>'))
(assets/'home.html').write_text((root/'home.html').read_text().replace('<!--MARK-->',mark))
html=(root/'../studio/index.html').read_text()
assert 'studioSave' in html and '/*FIXTURE*/' in html
import base64
logo=base64.b64encode(mark.encode()).decode()
html=html.replace("</style>",".brand>span>svg{display:none}.brand>span{background:#091622 url(data:image/svg+xml;base64,"+logo+") center/130% no-repeat}</style>")
hook="""window.studioExit=()=>prompt("studio.exit","");window.studioCsv=text=>prompt("studio.csv",text);window.studioSave=report=>prompt("studio.export",JSON.stringify(report,null,2));window.print=()=>prompt("studio.print","");"""
with TemporaryDirectory() as tmp:
    engine=Monitor(Path(tmp)/'fixture.db',synthetic)
    for i in reversed(range(8)):
        assert engine.scan(int(time.time())-60*i)
    data=dict(engine.snapshot(),name='Personal',mode='Simulation')
for name,connect in [('hosted',"'self'"),('demo',"'none'")]:
    script=hook+('window.studioAlerts=action=>prompt("studio.alerts",action);' if name=="hosted" else "")
    if name=='demo':script+='window.__PREVIEW__='+json.dumps(data).replace('<','\\u003c')+';'
    policy=f"""<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:; connect-src {connect}; base-uri 'none'; form-action 'none'">"""
    page=html.replace('<head>','<head>'+policy).replace('/*FIXTURE*/',script)
    if name=='hosted':page=page.replace('data-hosted="no"','data-hosted="yes"')
    (assets/(name+'.html')).write_text(page,encoding='utf-8')
