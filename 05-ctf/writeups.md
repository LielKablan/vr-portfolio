### Phase 6: CTF

This repository documents my work for Phase 6 of the Cyber Security Researcher track. It focuses on developing vulnerability-identification intuition across Binary Exploitation, Reverse Engineering, Web Exploitation, and `pwn.college` challenges.

> **Note:** picoGym challenges were solved on CyLab Security Academy (formerly picoCTF / picoGym).

---

#### picoGym — Binary Exploitation

##### 1. Format String 0 (Easy)
* **Category:** Binary Exploitation / Format String (CWE-134)
* **Source:** picoCTF 2024 / CyLab Security Academy
* **Vulnerability:** Uncontrolled format string passed directly to `printf(input)`

###### Vulnerability Analysis
The flaw exists because user input is passed directly into `printf(input)` as the format string itself, rather than safely using `printf("%s", input)`. An uncontrolled format string is dangerous because it allows an attacker to inject format specifiers (such as `%x`, `%p`, `%s`, `%114d`, or `%n`), enabling stack memory leaks, output inflation, arbitrary writes, or process crashes.

###### Exploitation Workflow
1. **Stage 1 (Patrick's Order):** Selected `Gr%114d_Cheese`. The `%114d` specifier forces `printf` to pad the printed output to 114 characters, satisfying the minimum length check without crashing.
2. **Stage 2 (SpongeBob's Order):** Selected `Cla%sic_Che%s%steak`. The `%s` specifier instructs `printf` to dereference a pointer from the stack. Because the referenced value is not a valid address, it triggers an immediate Segmentation Fault (`SIGSEGV`).
3. **Flag Extraction:** The binary's custom `sigsegv_handler` catches the crash and prints the flag.

###### Key Takeaway
Always treat user input as data, never as a format string (`printf("%s", input)` instead of `printf(input)`). Even without writing a traditional overflow payload, format specifiers like `%s` or `%p` can dereference invalid pointers or leak stack memory.

* **Flag:** `academy{...}`

---

##### 2. PIE TIME (Easy)
* **Category:** Binary Exploitation / PIE Bypass
* **Source:** picoCTF 2025 / CyLab Security Academy
* **Vulnerability:** Runtime address leak combined with unchecked function pointer execution

###### Vulnerability Analysis
Checking the binary with `pwn checksec vuln` shows full modern mitigations enabled (`Full RELRO`, `Stack Canary`, `NX`, and `PIE enabled`). Because PIE is enabled, the OS loads the binary at a randomized base address on every execution.

Inspecting `vuln.c` reveals two key behaviors:
1. **Built-in Info Leak:** `main()` prints its own runtime address (`printf("Address of main: %p\n", &main);`).
2. **Direct Control Flow Hijack:** The program reads a hex address via `scanf("%lx", &val)` and executes it directly through a function pointer (`void (*foo)(void) = (void (*)())val; foo();`). The target function `win()` reads and prints `flag.txt`.

###### Exploitation Workflow
Although PIE randomizes the base address at runtime, the **internal relative offsets** between functions inside the binary remain constant. Using `nm vuln | grep -E " (main|win)$"`, I extracted the static offsets:
* **`win` offset:** `0x12aa`
* **`main` offset:** `0x134c`
* **Fixed distance:** `0x134c - 0x12aa = 0xa2` bytes (`win` resides `0xa2` bytes before `main`).

Execution against the remote target (`nc xebec.cylabacademy.net 32390`):
1. Received the leaked runtime address of `main`: `0x62c44f5c234c`.
2. Subtracted the fixed offset (`0x62c44f5c234c - 0xa2`) to compute the runtime address of `win`: `0x62c44f5c22aa`.
3. Submitted `0x62c44f5c22aa`, redirecting execution directly to `win()` and printing the flag.

###### Key Takeaway
PIE defeats hardcoded addresses, not relative offsets. A single leaked address from the binary at runtime is enough to recover the PIE base and resolve any other function or gadget inside it.

* **Flag:** `academy{...}`

---

##### 3. heap 0 (Easy)
* **Category:** Binary Exploitation / Heap Overflow (CWE-122)
* **Source:** picoCTF 2024 / CyLab Security Academy
* **Vulnerability:** Unbounded `scanf("%s", input_data)` overflowing an adjacent heap chunk

###### Vulnerability Analysis
Inspecting `chall.c` shows that `init()` allocates two adjacent buffers on the heap using `malloc`:
1. `input_data` (5 bytes), initialized to `"pico"`.
2. `safe_var` (5 bytes), initialized to `"bico"`.

The win condition in `check_win()` simply checks whether `safe_var` has been modified (`strcmp(safe_var, "bico") != 0`). While the menu does not allow editing `safe_var` directly, option 2 (`write_buffer()`) reads user input via an unbounded `scanf("%s", input_data)`.

###### Exploitation Workflow
1. **Heap Layout Inspection:** Running option 1 (`Print Heap`) revealed the runtime heap addresses:
   * `input_data`: `0x617b0997a2b0` -> `"pico"`
   * `safe_var`: `0x617b0997a2d0` -> `"bico"`
2. **Offset Calculation:** Because the heap grows upward toward higher addresses, `safe_var` resides directly after `input_data` at a distance of `0x20` (**32 bytes**), due to allocator chunk alignment and metadata.
3. **Exploitation:** Selected option 2 (`Write to buffer`) and sent a string longer than 32 characters (a long sequence of `A`s), overflowing `input_data` and overwriting `safe_var` on the heap.
4. **Verification & Flag:** Confirmed via `Print Heap` that `safe_var` was overwritten, then selected option 4 (`Print Flag`) to pass `check_win()` and print the flag.

###### Key Takeaway
Buffer overflows are not limited to the stack. Whenever adjacent heap allocations lack bounds checking on input functions like `scanf("%s", ...)`, writing past one chunk corrupts neighboring heap data.

* **Flag:** `academy{...}`

---

#### picoGym — Reverse Engineering (`Picker` Series)

##### 1. Picker I (Easy)
* **Category:** Reverse Engineering
* **Source:** picoCTF / CyLab Security Academy
* **Vulnerability:** Unsanitized input passed to `eval()` (Arbitrary Code Execution)

###### Vulnerability Analysis
Reviewing the provided Python source code reveals two large C-code blocks (`esoteric1`, `esoteric2`) that act purely as decoys. The core logic sits in the main input loop:
```python
user_input = input('==> ')
eval(user_input + '()')
```
The program takes any string from the user, appends `()`, and evaluates it as Python code. Inspection of the remaining functions uncovers a `win()` function that reads `flag.txt` and prints each character as a space-separated hexadecimal value (`hex(ord(c))`).

###### Exploitation Workflow
1. Connected to the remote service via `nc`.
2. Entered `win` at the prompt, causing the program to execute `win()`.
3. Decoded the resulting hex bytes back to ASCII (using CyberChef / Python `int(x, 16)` + `chr()`), yielding the flag.

###### Key Takeaway
Never pass raw user input into `eval()`. Even when the developer expects only a specific function name, `eval()` allows invoking unintended internal functions or arbitrary code.

* **Flag:** `academy{...}`

---

##### 2. Picker II (Easy)
* **Category:** Reverse Engineering
* **Source:** picoCTF / CyLab Security Academy
* **Vulnerability:** Insufficient blacklist filter before `eval()`

###### Vulnerability Analysis
This challenge builds on `Picker I` by introducing a `filter()` function before calling `eval()`:
```python
def filter(user_input):
  if 'win' in user_input:
    return False
  return True
```
While entering `win` directly is now blocked (`Illegal input`), the underlying flaw remains unchanged: the input is still evaluated as arbitrary Python code via `eval(user_input + '()')`.

###### Exploitation Workflow
Instead of relying on the `win()` function, we can read and print the flag file directly using built-in Python functions:
```python
print(open('flag.txt').read())
```
*(Note: The trailing `()` appended by `eval(user_input + '()')` raises a `TypeError` on `None` after `print()` finishes, but the plaintext flag is already printed to stdout — saving the hex-decoding step. Alternatively, the filter can also be bypassed via string concatenation such as `eval('w' + 'in')`.)*

###### Key Takeaway
Blacklist-based input filtering (`if 'win' in user_input`) is fundamentally weak against code injection. As long as `eval()` runs on user-controlled input, attackers can achieve the same goal without referencing the blocked identifier.

* **Flag:** `academy{...}`

---

##### 3. Picker III (Medium)
* **Category:** Reverse Engineering
* **Source:** picoCTF / CyLab Security Academy
* **Vulnerability:** Arbitrary global variable overwrite via `exec()`

###### Vulnerability Analysis
To mitigate the direct `eval()` abuse from the previous challenges, `Picker III` restricts the user to a numbered menu (`1`–`4`) backed by a global string called `func_table`:
* `func_table` holds 4 function slots, each padded with spaces to exactly 32 characters (total length: `128` characters, enforced by `check_table()`).
* Selecting `1`–`4` calls `call_func(n)`, which extracts the `n`-th function name from `func_table` and runs `eval(func_name + '()')`.

However, option `3` triggers `write_variable()`, which allows modifying any global variable:
```python
exec('global '+var_name+'; '+var_name+' = '+value)
```
Two checks guard this input:
1. `filter_var_name()` uses regex (`^[a-zA-Z_][a-zA-Z_0-9]*$`) to ensure `var_name` is a valid Python identifier.
2. `filter_value()` blocks `;`, `(`, and `)` so functions cannot be invoked directly inside `write_variable()`.

Because `func_table` is a global variable whose contents are later executed by `call_func()`, overwriting `func_table` bypasses `filter_value()` without needing parentheses or semicolons.

###### Exploitation Workflow
1. Selected option `3` (`write_variable`).
2. Entered `func_table` as the variable name.
3. Entered `'win' + ' ' * 125` as the new value — creating a valid 128-character table (`3 + 125 = 128`) with `win` in slot 0 and no forbidden characters.
4. Selected option `1` (`call_func(0)`), which read `win` from the overwritten table and executed `win()`.
5. Decoded the hex output to retrieve the flag.

###### Key Takeaway
Restricting execution to a lookup table only works if the lookup table itself is immutable to the user. Combining dynamic code execution (`exec()`) with unprotected global state undermines both the menu restriction and the regex/character filters.

* **Flag:** `academy{...}`
