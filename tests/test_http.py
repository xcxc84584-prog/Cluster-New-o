import os, subprocess, sys, tempfile, time, json, unittest, urllib.request, urllib.error
from pathlib import Path
class GatewayTests(unittest.TestCase):
    def test_cli_http(self):
        with tempfile.TemporaryDirectory() as temp:
            # reserve and release a loopback ephemeral port
            import socket
            with socket.socket() as s:s.bind(("127.0.0.1",0));port=s.getsockname()[1]
            env={**os.environ,"CLUSTER_OWNER_TOKEN":"o"*32,"CLUSTER_AGENT_TOKEN":"g"*32,"CLUSTER_ADMIN_TOKEN":"a"*32,"CLUSTER_PORT":str(port)}
            service=subprocess.Popen([sys.executable,"-m","cluster.service","--trusted-local","--state",str(Path(temp)/"state"),"--port",str(port)],env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            try:
                url=f"http://127.0.0.1:{port}/"
                for _ in range(50):
                    try:
                        with urllib.request.urlopen(url+"owner",timeout=.2) as response:self.assertIn(b"Cluster Log V1.27",response.read())
                        break
                    except OSError:time.sleep(.1)
                else:self.fail("service failed to start")
                with urllib.request.urlopen(url+"health",timeout=2) as response:
                    self.assertEqual(response.status,200)
                    self.assertEqual(response.headers.get("Access-Control-Allow-Origin"),None)
                    self.assertEqual(response.headers.get("Cache-Control"),"no-store")
                    self.assertEqual(response.headers.get("X-Frame-Options"),"DENY")
                    self.assertEqual(response.headers.get("Referrer-Policy"),"no-referrer")
                    self.assertIn("camera=()",response.headers.get("Permissions-Policy",""))
                    health=json.loads(response.read())
                    self.assertEqual(health["status"],"OK")
                    self.assertFalse(health["cloud_auth"])
                    self.assertFalse(health["local_gateway_exposed"])
                blocked=urllib.request.Request(url+"health",headers={"Host":"attacker.invalid"})
                with self.assertRaises(urllib.error.HTTPError) as denied:
                    urllib.request.urlopen(blocked,timeout=2)
                self.assertEqual(denied.exception.code,403)
                def cli(role,*args):
                    return subprocess.run([sys.executable,"-m","cluster",*args],env={**env,"CLUSTER_TOKEN":env["CLUSTER_"+role.upper()+"_TOKEN"],"CLUSTER_ROLE":role},capture_output=True,text=True,timeout=10)
                work=Path(temp)/"work";work.mkdir();(work/"a.txt").write_text("actual")
                self.assertEqual(cli("owner","write","mount","work","--path",str(work)).returncode,0)
                self.assertEqual(cli("owner","write","permission","work:/","--mask","8","--expected-version","2").returncode,0)
                output=cli("agent","read","file","work:/a.txt")
                self.assertEqual(output.returncode,0,output.stderr)
                self.assertEqual(json.loads(output.stdout)["output"]["content_base64"],"YWN0dWFs")
                self.assertEqual(cli("agent","read","perm","work:/a.txt").returncode,2)
                self.assertEqual(cli("agent","read","log","ALL").returncode,3)
                audit=cli("admin","read","log","ALL")
                self.assertEqual(audit.returncode,0,audit.stderr)
                self.assertTrue(all(e["visibility_mask"]&2 for e in json.loads(audit.stdout)["output"]))
            finally: service.terminate();service.wait(timeout=5)
