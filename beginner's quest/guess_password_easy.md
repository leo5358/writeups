## Guess Password Easy (from beginners quest google CTF)
---

[link](https://capturetheflag.withgoogle.com/beginners-quest)
[source code of the problem](https://storage.googleapis.com/2025-bq-attachments/d28ab559342d3f18e5851a17c74c9cf044769b7a2b20fbce162e3e41c96fe357fa7cf29e43ecd0180df43c0f3a9849b1439e88eb379c23203845c5474b3a5de9.zip)

---
### Problem:
```c
#include <iostream>
#include <cstring>
#include <string>
#include <unistd.h>
#include "openssl/sha.h"

using namespace std;

void sha256(const string & inputStr, unsigned char * sha256_output)
{
    SHA256((const unsigned char*)inputStr.c_str(), inputStr.size(), sha256_output);
}

string generateRandomPassword()
{
    string res(20, '.');
    for (int i = 0; i < 20; ++i) {
        res[i] = 'a' + rand() % 26;
    }
    return res;
}

int main() {
    srand(time(0));
    while (1)
    {
        string serverPassword = generateRandomPassword();
        cout << "Password is " << serverPassword.substr(0,5) << "..............." << endl;
        cout << "Your guess: ";
        string userPassword;
        cin >> userPassword;

        // Calculate sha256 hashes to protect from a timing attack.
        char serverPasswordHash[SHA256_DIGEST_LENGTH];
        char userPasswordHash[SHA256_DIGEST_LENGTH];
        sha256(serverPassword, (unsigned char*)serverPasswordHash);
        sha256(userPassword, (unsigned char*)userPasswordHash);

        // DO NOT USE strcmp() as the buffers are not NULL-terminated!!!
        if (strncmp(serverPasswordHash, userPasswordHash, SHA256_DIGEST_LENGTH) == 0) {
            system("cat /flag");
            break;
        }
        cout << "Wrong! Try again in a second..." << endl;
        sleep(1);
    }

    return 0;
}
```

### Solution:

#### key vuln: 
1. `srand(time(0))`
    `srand()` 並不是一個安全的隨機數是可以再現的（意及只要拿到一樣的seed，就能生成一樣的隨機數），
    且`time(0)`只有取到秒級的精準度，且只有呼叫一次,意味著程式進入了之後便不再變動。

2. `serverPassword.substr(0,5)`
    題目洩漏了密碼前五個字，使攻擊者能夠更加快速的驗證，自己預測的seed是否正確。
#### Attack:

##### Sol code:
```python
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
```
<img width="940" height="495" alt="SS2026-01-15_19-00-28" src="https://github.com/user-attachments/assets/95270926-c5d8-4293-bfe3-d0d7e34f77cf" />


##### Exploit Strategy
1. 時間同步
    先以當前本地的時間戳作為基準
2. 種子爆破
    伺服器端的時間不一定與本機相同，因此在 `now - 30` 到 `now + 30`的區間進行窮舉，
    窮舉出所有的seed。
3. 模擬生成
    使用python的`ctype`呼叫`libc.rand()`，模擬與伺服器相同隨機序列。
4. 驗證
    確認前五碼與伺服器輸出的相同，確認相同後提交。


