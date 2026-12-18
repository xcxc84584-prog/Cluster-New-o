"""Single gateway per state directory; OS releases lock on process exit."""
import os
from pathlib import Path

class StateLock:
    def __init__(self, state, filename="gateway.lock"):
        self.state=Path(state).resolve()
        self.handle=None;self.filename=filename
    def acquire(self):
        self.state.mkdir(parents=True,exist_ok=True)
        self.handle=open(self.state/self.filename,"a+b")
        try:
            if os.name=="nt":
                import msvcrt
                if self.handle.seek(0,2)==0:
                    self.handle.write(b"0");self.handle.flush()
                self.handle.seek(0)
                msvcrt.locking(self.handle.fileno(),msvcrt.LK_NBLCK,1)
            else:
                import fcntl
                fcntl.flock(self.handle,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BaseException:
            self.close();raise
    def close(self):
        if self.handle is not None:
            self.handle.close();self.handle=None
