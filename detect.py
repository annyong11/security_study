#%%
# Step 1. 파일 읽어서 한 줄씩 출력하기
with open("auth.log") as f:
    for line in f:
        # print 실행시 기본으로 줄바꿈 들어감
        # 파일안은 이미 줄바꿈으로 각 줄이 나눠져 있음
        # .strip으로 print 기본 줄바꿈 없애줌
        # .strip 없는 경우, 줄 사이 빈줄 있음
        print(line.strip()) 
    # f.seek(0) #책갈피 커서 맨 앞으로
    # for line in f:
    #     print(line)
# %%
# Step 2. 한 줄을 칸으로 나누기
line = "1 2 FAIL 4 ip=0"
parts = line.split()
#print(parts)
# 파일 내용 중 결과와 ip만 꺼내 출력
# Step 3. FAIL만 골라서 IP별로 탐지된 수 세기 (딕셔너리)
counts = {}
with open("auth.log") as f:
    for line in f:
        parts = line.split() #[0,1,2,3,4]
        ip = parts[4].split("=")
        #print(parts[2], ip[1])
        if parts[2]=="FAIL" and ip[1] in counts:
            counts[ip[1]] += 1  
        if parts[2]=="FAIL" and ip[1] not in counts:
            counts[ip[1]] = 1  

print(counts)
 
# %%
# Step 4. 많은 순서로 정렬하기
#print(sorted(counts))
ranked = sorted(counts.items(),key=lambda x:x[1],reverse=True)
for ip, count in ranked:
    print(f"{ip} {count}회")

# %%
# Step 5. 결과를 CSV로 저장하기
import csv

with open("result.csv", "w", newline="") as f:
    writer = csv.writer(f)
    writer.writerow(["ip", "fail_count"])
    for ip, count in ranked:
        writer.writerow([ip, count])


# %%
