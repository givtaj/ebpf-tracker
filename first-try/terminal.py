# Runs a command in a terminal of its own, as a person does, and keeps what it prints.
# When the file STOP appears, it presses Ctrl-C.
#   python3 terminal.py OUTPUT STOP COMMAND...
import os, pty, select, sys, time

output, stop, command = sys.argv[1], sys.argv[2], sys.argv[3:]
pid, terminal = pty.fork()
if pid == 0:
    os.execvp(command[0], command)
pressed = None
with open(output, "wb", buffering=0) as file:
    while True:
        if select.select([terminal], [], [], 0.2)[0]:
            try:
                data = os.read(terminal, 65536)
            except OSError:
                break
            if not data:
                break
            file.write(data)
        if pressed is None and os.path.exists(stop):
            os.write(terminal, b"\x03")
            pressed = time.time()
        if pressed and time.time() - pressed > 15:
            print("Ctrl-C did not end it within 15 s")
            os.kill(pid, 9)
            break
status = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
print(f"the program ended with {status}, " + (f"{time.time() - pressed:.1f} s after Ctrl-C" if pressed else "by itself"))
