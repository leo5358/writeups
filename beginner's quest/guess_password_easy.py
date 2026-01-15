
from pwn import *
import time
from ctypes import CDLL
import re

host = 'guess-password-easy.2025-bq.ctfcompetition.com'
port = 1337
libc = CDLL("libc.so.6")

def get_full_password(seed):
    libc.srand(seed)
    password = ""
    for _ in range(20):
        password += chr(ord('a') + (libc.rand() % 26))
    return password

def solve():
    r = remote(host, port)

    try:
        data = r.recvuntil(b"Your guess: ").decode()
        match = re.search(r"Password is ([a-z]{5})", data)

        if not match:
            log.failure("Failed to parse password hint")
            return

        hint = match.group(1)
        log.info(f"Received server hint: {hint}")

        now = int(time.time())
        found_password = None

        log.info("Synchronizing PRNG sequence...")
        for offset in range(-30, 31):
            seed = now + offset
            candidate = get_full_password(seed)
            if candidate.startswith(hint):
                log.success(f"Match found! Seed = {seed}")
                found_password = candidate
                break

        if found_password:
            log.info(f"Sending predicted password: {found_password}")
            r.sendline(found_password.encode())

            result = r.recvall(timeout=2).decode()
            log.success("Received server response:")
            print(result)
        else:
            log.failure("Brute-force failed. Check time offset between server and local machine.")

    except Exception as e:
        log.failure(f"Exception occurred: {e}")
    finally:
        r.close()

if __name__ == "__main__":
    solve()
