print("hello security")

ip = "192.168.0.10"
count = 3
print(ip, count)

user = "admin"
fail = 5
print(user, fail)

ips = ["10.0.0.1", "10.0.0.2", "10.0.0.1"]
print(ips[0])
print(len(ips))

ips_2 = ["0.0.0.1", "0.0.0.2", "0.0.0.3", "0.0.0.4", "0.0.0.5"]
print(ips_2[4])
print(len(ips_2))

for ip in ips:
    print("접속:", ip)

for ip in ips_2:
    if ip == "0.0.0.2":
        print("의심 ip 발견:", ip)

nums = [1, 5, 12, 3, 20]
for i in nums:
    if i > 10:
        print(i)

print(ip,count)

#오늘의 과제
#1. "10.0.0.5" 몇 번 나옴?
#%%
ips = ["10.0.0.5", "10.0.0.2", "10.0.0.5", "10.0.0.9", "10.0.0.5", "10.0.0.2"]
num5 = 0
for i in ips:
    if i == "10.0.0.5":
        num5+=1
print(num5)
    
# %%
