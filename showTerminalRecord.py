import os

session = input("session_id:")
base_dir = os.path.join(os.getcwd(), 'data', 'terminal_record')
safe_path = os.path.realpath(os.path.join(base_dir, session + '.txt'))
if not (safe_path == os.path.realpath(base_dir) or safe_path.startswith(os.path.realpath(base_dir) + os.sep)):
    print("非法路径")
    exit(1)
if not os.path.exists(safe_path):
    print(f"文件不存在: {safe_path}")
    exit(1)

with open(safe_path, 'r+') as fd:
    while True:
        text = fd.read(1024)
        if text == "":
            break
        print(text, end='')
