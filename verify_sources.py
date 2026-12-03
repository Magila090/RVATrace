from pathlib import Path
import hashlib
import sys
ARCHIVES = [
 ('jdk','OpenJDK25U-jdk-sources_25.0.5.1_2.tar.gz',3,'3fb4af3a690f6c0f47462f3f813a8f09dc4a237f0c6ab462a764f15bc15313a7'),
 ('qt','qt-everywhere-src-6.12.1.tar.xz',9,'cedb7a6dd4aec5d1c9d03df46028a523c9a274869528a6f3041667f47d14966f'),
 ('pyside','pyside-setup-everywhere-src-6.12.1.tar.xz',1,'0aa1cc6fccad1a3d326c01a793597d2c7cc9c81a9da2c2dd37e5d0bab04f2300'),
]

def digest(paths):
 h=hashlib.sha256()
 for p in paths:
  with p.open('rb') as f:
   for b in iter(lambda:f.read(1024*1024),b''): h.update(b)
 return h.hexdigest()

def check_archives(s):
 found=[]
 for folder,name,count,expected in ARCHIVES:
  files=[s/folder/(name+f'.{i:03d}') for i in range(1,count+1)] if count>1 else [s/folder/name]
  if not all(p.is_file() for p in files): raise ValueError(f'Missing expected files: {name}')
  if digest(files)!=expected: raise ValueError(f'SHA-256 mismatch: {name}')
  found.extend((p,Path(folder)/p.name) for p in files)
  print('OK:',name,flush=True)
 return found


if __name__ == "__main__":
 try: check_archives(Path(__file__).resolve().parent)
 except (OSError, ValueError) as e: print(e);sys.exit(1)
