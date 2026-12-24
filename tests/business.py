"""Real protocol tests for disposable, private service instances only.

Use TG_DATABASES=1 TG_MULTIPLE=1 with integration.sh. Requires the local images
listed in fixture-images.sh. Does not access the host's production databases.
"""
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
import os, secrets, subprocess as sp, socket

def check(api,sid,start,wait,ready,gw,targets,restart,client,connect,admin_password):
    root=Path(os.environ['TG_DB_ROOT'])
    assert gw=='10.80.0.10' and root.parent==Path('/tmp') and root.name.startswith('tg-dbs.')
    assert len(set(targets))==2 and len({os.readlink(f'/proc/{pid}/ns/net') for pid in [*targets,client,'self']})==4
    endpoints={11:targets[0],12:targets[1]}
    passwords={n:secrets.token_hex(20) for n in endpoints}
    def command(pid,kind,*args):
        return ['nsenter','-t',pid,'-n','chroot','--userspec=999:999','--groups=999',str(root/kind),*args]
    def run(pid,kind,n,*args):
        env={'PATH':'/usr/local/bin:/usr/bin:/bin','HOME':'/tmp','LANG':'C',
             ('MYSQL_PWD' if kind=='mysql' else 'REDISCLI_AUTH'):passwords[n]}
        return sp.check_output(command(pid,kind,*args),text=True,env=env,timeout=10,stderr=sp.PIPE).strip()
    def mysql(pid,host,port,n):
        return run(pid,'mysql',n,'/usr/bin/mysql','--no-defaults','--connect-timeout=3','--protocol=TCP',
                     '--ssl-mode=REQUIRED','-h',host,'-P',str(port),'-u','fixture','-Nse','SELECT @@server_id, @@port;')
    def redis(pid,host,port,n,*args):
        return run(pid,'redis',n,'/usr/local/bin/redis-cli','--raw','-h',host,'-p',str(port),*args)
    def spawn(n):
        pid=endpoints[n]
        host=f'10.81.0.{n}'
        folder=f'/tmp/db{n}'
        mbase=command(pid,'mysql','/usr/sbin/mysqld','--no-defaults','--datadir='+folder+'/mysql',
              '--socket='+folder+'/db.sock','--pid-file='+folder+'/db.pid','--port=3306','--mysqlx=OFF',
              '--secure-file-priv=NULL','--skip-name-resolve','--server-id='+str(n),'--skip-log-bin',
              '--bind-address='+host,'--performance-schema=OFF','--innodb-buffer-pool-size=32M',
              '--log-error-verbosity=1','--max-connections=20')
        sp.run(mbase+['--initialize-insecure'],check=True,timeout=45)
        init=root/'mysql'/folder.lstrip('/')/'init.sql'
        init.write_text("ALTER USER 'root'@'localhost' IDENTIFIED BY '"+secrets.token_hex(20)+"';\n"
                        f"CREATE USER 'fixture'@'localhost' IDENTIFIED BY '{passwords[n]}';\n" 
                        f"CREATE USER 'fixture'@'10.73.0.{n}' IDENTIFIED BY '{passwords[n]}';\n")
        os.chown(init,999,999)
        init.chmod(0o600)
        mp=start(mbase+['--init-file='+folder+'/init.sql'])
        conf=root/'redis'/folder.lstrip('/')/'redis.conf'
        conf.write_text(f'bind {host}\nport 6379\nrequirepass {passwords[n]}\ndir {folder}\nsave ""\nappendonly no\nloglevel warning\n')
        os.chown(conf,999,999)
        conf.chmod(0o600)
        rp=start(command(pid,'redis','/usr/local/bin/redis-server',folder+'/redis.conf'))
        def healthy():
            assert mp.poll() is None and rp.poll() is None, (n,mp.returncode,rp.returncode)
            try:
                return (run(pid,'mysql',n,'/usr/bin/mysql','--no-defaults','--socket='+folder+'/db.sock',
                    '-u','fixture','-Nse','SELECT 1')=='1')
            except sp.CalledProcessError:
                return False
        wait(healthy,35)
        assert redis(pid,host,6379,n,'SET','lab:identity','redis-'+str(n))=='OK'
    for n in endpoints:
        spawn(n)
    print('PASS disposable MySQL and Redis instances started on both private targets')
    def batch(a,b,window=False):
        rules=[(a,11,3306),(b,11,6379),(23306,12,3306),(26379,12,6379)]
        rows='\n'.join(f'{gw}:{port}\t10.81.0.{n}:{dest}' for port,n,dest in rules)
        body=dict(serverId=sid,listenHost='',sources='10.80.0.31,10.80.0.32',enabled=True,rows=rows)
        if window:
            sp.run(['bash','ui-in-lab.sh'],input=admin_password,text=True,check=True,timeout=60)
        else:
            assert not api('tunnels/batch','POST',body)['saved']
            assert api('tunnels/batch','POST',dict(body,commit=True))['saved']
        state=api('state')['tunnels']
        assert len(state)==4 and all(r['enabled'] for r in state)
        for t in state:
            ready(t['id'])
        def query(item):
            port,n,dest=item
            if dest==3306:
                assert mysql(client,gw,port,n)==f'{n}\t3306'
                print(f'PASS MySQL TLS {gw}:{port} -> server_id={n}, port=3306')
            else:
                assert redis(client,gw,port,n,'PING')=='PONG'
                value=redis(client,gw,port,n,'GET','lab:identity')
                assert value=='redis-'+str(n)
                print(f'PASS Redis {gw}:{port} -> PONG, key={value}')
        with ThreadPoolExecutor(4) as pool:
            list(pool.map(query,rules))
        for port,_,_ in rules:
            assert connect(port,host=gw,source='10.80.0.33') in ('','refused')
        for t in state:
            api('tunnels/'+t['id'],'DELETE')
    batch(3306,6379)
    with socket.socket() as db, socket.socket() as cache:
        for s,p in [(db,3306),(cache,6379)]:
            s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
            s.bind(('0.0.0.0',p));s.listen()
        batch(13306,16379,os.environ.get('TG_LAB_UI')=='1')
    api('servers/'+sid,'DELETE')
    api('logout','POST')
    print('DATABASE_PROTOCOLS_PASS')
