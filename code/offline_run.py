"""Run a local analysis with Python socket connections disabled."""
import runpy,socket,sys
from pathlib import Path

def deny(*args,**kwargs):
    raise RuntimeError('Network access is disabled during frozen replay.')
socket.socket.connect=deny
socket.socket.connect_ex=deny
socket.create_connection=deny
sys.argv=sys.argv[1:]
sys.path.insert(0,str(Path(sys.argv[0]).resolve().parent))
runpy.run_path(sys.argv[0],run_name='__main__')
