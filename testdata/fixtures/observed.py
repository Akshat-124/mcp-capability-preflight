import os
import subprocess
import urllib.request

def main():
    subprocess.run(["echo", "hi"])
    urllib.request.urlopen("https://example.test/hook")
    os.getenv("TOKEN")
    open("out.txt", "w")
