# This software is supplied under the MIT License. See LICENSE.txt.

import shlex
import subprocess
import threading
import time

from process_utils import stop_process


def run_shared_subscription(pub, sub, url, *, pub_qos, stagger=0):
    # run_test retries the entire stage in this interpreter. Keep both
    # counters and readers local to one attempt.
    filters = ["$share/a/topic_share"] * 3 + ["topic_share", "$share/b/topic_share"]
    counts = [0] * len(filters)
    changed = threading.Condition()
    subscribers = []
    readers = []
    exited = []

    def totals():
        return sum(counts[:3]), counts[4], counts[3]

    def read_messages(index, process):
        with process.stdout:
            for line in process.stdout:
                if line.strip() == "message":
                    with changed:
                        counts[index] += 1
                        changed.notify()
        with changed:
            exited.append(index)
            changed.notify()

    publisher = [pub, *shlex.split(url), "-t", "topic_share", "-V", "5",
                 "-m", "message", "-q", str(pub_qos), "--repeat", "10"]
    try:
        for i, topic in enumerate(filters):
            if i and stagger:
                time.sleep(stagger)
            process = subprocess.Popen(
                [sub, *shlex.split(url), "-t", topic], stdout=subprocess.PIPE, text=True)
            subscribers.append(process)
            reader = threading.Thread(target=read_messages, args=(i, process))
            reader.start()
            readers.append(reader)

        time.sleep(6)
        subprocess.run(publisher, check=True, timeout=15)
        with changed:
            changed.wait_for(lambda: exited or min(totals()) >= 10 or max(totals()) > 10,
                             timeout=15)
            early_exits = list(exited)
    except (OSError, subprocess.SubprocessError) as exc:
        print(f"Shared subscription test failed! {exc}")
        return False
    finally:
        for process in subscribers:
            stop_process(process)
        for reader in readers:
            reader.join()

    # Drain all output before requiring exactly ten per group and ten
    # on the ordinary subscription, including on a retried attempt.
    a, b, plain = totals()
    if early_exits or (a, b, plain) != (10, 10, 10):
        print(f"Shared subscription test failed! A={a}/10 {counts[:3]}, "
              f"B={b}/10, ordinary={plain}/10")
        print(shlex.join(publisher))
        for i, process in enumerate(subscribers):
            status = f" exited={process.returncode}" if i in early_exits else ""
            print(f"{shlex.join(process.args)} received={counts[i]}{status}")
        return False

    print("Shared subscription test passed!")
    return True
