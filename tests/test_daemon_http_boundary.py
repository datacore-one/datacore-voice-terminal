"""The voice daemon authenticates requests and redacts provider errors."""
import importlib.util
import json
from pathlib import Path
import threading
from http_utils import BoundedHTTPServer

def test_voice_daemon_auth_missing_duplicate_and_errors(monkeypatch):
    monkeypatch.setenv("DAEMON_AUTH_TOKEN", "synthetic-initial")
    path=Path(__file__).resolve().parents[1]/'lib/daemon_health.py'
    spec=importlib.util.spec_from_file_location('audit_daemon_health',path)
    module=importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
    monkeypatch.setattr(module, 'AUTH_TOKEN', '')
    monkeypatch.setattr(module, '_load_telegram_token', lambda: 'SYNTHETIC-TOKEN')
    monkeypatch.setenv('TELEGRAM_CHAT_ID','synthetic-chat')
    def fail(*a, **kw):
        raise ValueError('SYNTHETIC-TOKEN private provider detail')
    monkeypatch.setattr(module, 'secret_urlopen', fail)
    server=BoundedHTTPServer(('127.0.0.1',0),module.HealthHandler)
    thread=threading.Thread(target=server.serve_forever,daemon=True); thread.start()
    import http.client
    def request(method,path,headers=()):
        client=http.client.HTTPConnection(*server.server_address,timeout=3)
        client.putrequest(method,path)
        for key,value in headers: client.putheader(key,value)
        client.putheader('Content-Length','0'); client.endheaders()
        response=client.getresponse(); result=(response.status,dict(response.getheaders()),response.read());client.close();return result
    try:
        assert request('GET','/daemon/status')[0] == 401
        status,headers,body=request('GET','/daemon/health')
        assert status == 200 and 'telegram_configured' not in json.loads(body)
        assert 'Access-Control-Allow-Origin' not in headers
        monkeypatch.setattr(module,'AUTH_TOKEN','synthetic-auth')
        assert request('GET','/daemon/status',[('Authorization','Bearer synthetic-auth')]*2)[0] == 401
        status,_,body=request('POST','/daemon/test-telegram',[('Authorization','Bearer synthetic-auth')])
        assert status == 502 and b'SYNTHETIC-TOKEN' not in body
    finally:
        server.shutdown(); server.server_close();thread.join(3)

