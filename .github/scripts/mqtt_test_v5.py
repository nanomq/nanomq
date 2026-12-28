#!/usr/bin/python3
import subprocess
import shlex
import os
from multiprocessing import Process, Value
import time
import signal
from process_utils import stop_process
from shared_subscription import run_shared_subscription

g_port = 1883
g_addr = "127.0.0.1"
g_sub = "mosquitto_sub"
g_pub = "mosquitto_pub"

g_url = " -h {addr} -p {port} ".format(addr = g_addr, port = g_port)


def clear_subclients():
    entries = os.popen("pidof mosquitto_sub")

    for line in entries:
        for pid in line.split():
            try:
                os.kill(int(pid), signal.SIGKILL)
            except ProcessLookupError:
                pass
    entries.close()

def cnt_substr(cmd, n, pid, message):
    process = subprocess.Popen(cmd,
                               stdout=subprocess.PIPE,
                               universal_newlines=True)
    pid.value = process.pid
    while True:
        output = process.stdout.readline()
        if output == "":
            return
        if message in output:
            n.value += 1

def cnt_message(cmd, n, pid, message):
    process = subprocess.Popen(cmd,
                               stdout=subprocess.PIPE,
                               universal_newlines=True)

    pid.value = process.pid
    while True:
        output = process.stdout.readline()
        if output == "":
            return
        if output.strip() == message:
            n.value += 1

def test_shared_subscription():
    return run_shared_subscription(g_pub, g_sub, g_url, pub_qos=0)


def test_topic_alias():

    s_cmd = g_sub + g_url + "-t 'topic' -q 1"
    p_cmd = g_pub + g_url + "-t topic -V 5 -m message -D Publish topic-alias 10 -d -q 1"
    pub_cmd = shlex.split(p_cmd)
    sub_cmd = shlex.split(s_cmd)

    cnt = Value('i', 0)
    pid = Value('i', 0)
    process1 = Process(target=cnt_message, args=(sub_cmd, cnt, pid, "message"))
    process1.start()
    time.sleep(1)

    for i in range(3):
        result = subprocess.run(
        pub_cmd,
        stdout=subprocess.PIPE,
        universal_newlines=True,
        timeout=10,
        )
    if result.returncode != 0:
        print("Topic alias publisher failed!")
        print(result.stdout)
        print(pub_cmd)
    if i < 5:
        time.sleep(5)

    times = 0
    while True:
        if cnt.value == 3 or times == 3:
            break
        time.sleep(2)
        times += 1

    time.sleep(5)
    stop_process(process1, pid)
    if cnt.value == 3:
        print("Topic alias test passed!")
        return True
    else:
        print("Sub client did not receive message * 3, only", cnt.value, "received")
        print(s_cmd)
        print(p_cmd)
        print("Topic alias test failed!")
        return False



def test_user_property():
    s_cmd = g_sub + g_url + "-t 'topic_test' -V 5 -F %P"
    p_cmd = g_pub + g_url + "-t topic_test -m aaaa -V 5 -D Publish user-property user property"
    pub_cmd = shlex.split(p_cmd)
    sub_cmd = shlex.split(s_cmd)

    cnt = Value('i', 0)
    pid = Value('i', 0)
    process1 = Process(target=cnt_message, args=(sub_cmd, cnt, pid, "user:property"))
    process1.start()

    time.sleep(1)
    process2 = subprocess.Popen(pub_cmd,
                               stdout=subprocess.PIPE,
                               universal_newlines=True)

    times = 0
    while True:
        if cnt.value == 1:
            stop_process(process1)
            break
        time.sleep(1)
        times += 1
        if times == 5:
            break
    
    stop_process(process1, pid)
    if times == 5:
        print("Sub client did not receive User property")
        print(s_cmd)
        print(p_cmd)
        print("User property test failed!")
        return False
    else:
        print("User property test passed!")
        return True

def test_session_expiry():
    s_cmd = g_sub + g_url + "-t 'topic_test' --id client -x 5 -c -q 1 -V 5"
    p_cmd = g_pub + g_url + "-t topic_test -m message -V 5 -q 1"
    pub_cmd = shlex.split(p_cmd)
    sub_cmd = shlex.split(s_cmd)

    process1 = subprocess.Popen(sub_cmd,
                               stdout=subprocess.PIPE,
                               universal_newlines=True)

    time.sleep(1)
    stop_process(process1)
    process2 = subprocess.Popen(pub_cmd,
                               stdout=subprocess.PIPE,
                               universal_newlines=True)
    time.sleep(0.5)
    cnt = Value('i', 0)
    pid = Value('i', 0)
    process3 = Process(target=cnt_message, args=(sub_cmd, cnt, pid, "message"))
    process3.start()
    time.sleep(4)
    stop_process(process3, pid)
    if cnt.value != 1:
        print("Session message was not received before session message expire")
        print(s_cmd)
        print(p_cmd)
        print("Session expiry interval test failed")
        return False

    # TODO use another connection, test if we can not get message
    # process2 = subprocess.Popen(pub_cmd,
    #                            stdout=subprocess.PIPE,
    #                            universal_newlines=True)
    # cnt = Value('i', 0)
    # pid = Value('i', 0)
    # process3 = Process(target=cnt_message, args=(sub_cmd, cnt, pid, "message"))
    # process3.start()
    # time.sleep(2)
    # process3.terminate()
    # os.kill(pid.value, signal.SIGKILL)
    
    # if cnt.value == 1:
    #     print("Session expiry interval test passed!")
    # else:
    #     print("Session expiry interval test failed")
    return True

def test_message_expiry():
    pub_cmd = shlex.split("mosquitto_pub -t topic_test {} -m message -V 5 -q 1 -D publish message-expiry-interval 3 -r".format(g_url))
    sub_cmd = shlex.split("mosquitto_sub -t topic_test {} -q 1 -V 5".format(g_url))

    process1 = subprocess.Popen(pub_cmd,
                               stdout=subprocess.PIPE,
                               universal_newlines=True)

    time.sleep(1)
    cnt = Value('i', 0)
    pid = Value('i', 0)
    process2 = Process(target=cnt_message, args=(sub_cmd, cnt, pid, "message"))
    process2.start()
    time.sleep(2)
    stop_process(process2, pid)
    if cnt.value != 1:
        print("Message expiry interval test failed!")
        return False

    time.sleep(3)

    pid = Value('i', 0)
    process2 = Process(target=cnt_message, args=(sub_cmd, cnt, pid, "message"))
    process2.start()
    time.sleep(2)
    stop_process(process2, pid)
    if cnt.value == 1:
        print("Message expiry interval test passed!")
        return True
    else:
        print("Message expiry interval test failed!")
        return False

def test_retain_as_publish():
    pr_cmd = g_pub + g_url + "-t topic -V 5 -m retain/as/published -d --retain"
    sr_cmd = g_sub + g_url + "-t topic -V 5 --retain-as-published -d"
    sc_cmd = g_sub + g_url + "-t topic -V 5 -d"
    pcr_cmd = g_pub + g_url + "-t topic -V 5 -m \"\" -d"

    pub_retain_cmd = shlex.split(pr_cmd)
    sub_retain_cmd = shlex.split(sr_cmd)
    sub_common_cmd = shlex.split(sc_cmd)
    pub_clean_retain_cmd = shlex.split(pcr_cmd)

    process1 = subprocess.Popen(pub_retain_cmd,
                               stdout=subprocess.PIPE,
                               universal_newlines=True)
    cnt = Value('i', 0)
    pid1 = Value('i', 0)
    process2 = Process(target=cnt_substr, args=(sub_common_cmd, cnt, pid1, " r1,"))
    process2.start()

    cnt1 = Value('i', 0)
    pid2 = Value('i', 0)
    process3 = Process(target=cnt_substr, args=(sub_retain_cmd, cnt1, pid2, " r1,"))
    process3.start()

    time.sleep(1)

    ret = True
    if cnt.value != 1 or cnt1.value != 1:
        print(pr_cmd)
        print(sr_cmd)
        print(sc_cmd)
        print(pcr_cmd)
        print("Retain As Published test failed!")

        ret = False
    else:
        print("Retain As Published test passed!")

    process4 = subprocess.Popen(pub_clean_retain_cmd,
                               stdout=subprocess.PIPE,
                               universal_newlines=True)

    stop_process(process1)
    stop_process(process2, pid1)
    stop_process(process3, pid2)
    stop_process(process4)

    time.sleep(2)
    return ret

def mqtt_v5_test():
    # test_message_expiry()
    return test_session_expiry() and test_user_property() and test_shared_subscription() and test_topic_alias() and test_retain_as_publish()
