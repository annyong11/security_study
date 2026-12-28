# ===== 0. 준비: 필요한 도구 불러오기 =====
import boto3                      # AWS에 물어보는 도구 (AWS가 만든 파이썬 라이브러리)
import json                       # 원본 결과를 JSON 파일로 저장하는 도구
import csv                        # 리포트를 CSV(엑셀에서 열리는 표)로 저장하는 도구
from datetime import datetime     # 지금 날짜·시간을 얻는 도구

# AWS 서비스별 '창구' 만들기. aws configure로 넣은 키·리전(서울)을 자동으로 씀
iam = boto3.client("iam")         # IAM(사용자·권한)에 물어볼 창구 / 리전 없음.전역 서비스
ec2 = boto3.client("ec2")         # EC2(보안그룹·리전 목록)에 물어볼 창구 / 리전 서비스.기본값 리전

now = datetime.now().strftime("%Y%m%d_%H%M%S")  # 점검 시각을 '20261217_183000' 같은 글자로 만듦 (파일 이름·기록용)
results = []   # 리포트에 들어갈 점검 결과 목록 (한 줄 = 딕셔너리 하나)
raw = {}       # AWS가 준 원본 응답을 모아두는 딕셔너리 (증거용)

# ===== 점검 실행 계정 기록 =====
who = boto3.client("sts").get_caller_identity()   # 지금 이 키로 요청하면 누구로 인식되는지 확인
raw["caller_identity"] = who                       # 증적: 누가 점검했는지 원본에 저장 (계정 ID 포함 전체)
print("점검 실행 사용자:", who["Arn"])              # 화면에도 출력

# ===== 점검 1-1: 루트 계정 MFA =====
summary = iam.get_account_summary()["SummaryMap"]  # 계정 전체 요약 정보 받기 (결과는 딕셔너리, 그중 "SummaryMap" 칸만 꺼냄)
raw["account_summary"] = summary                   # 원본을 증거로 보관
if summary["AccountMFAEnabled"] == 1:              # AccountMFAEnabled = 루트 사용자의 MFA 상태 (IAM 사용자 아님). 1=켜짐, 0=꺼짐
    root_result = "PASS"
    root_reason = ""
    root_fix = ""
else:
    root_result = "FAIL"
    root_reason = "루트 MFA 미설정"
    root_fix = "루트 계정에 MFA 등록"
results.append({                                    # 결과 한 줄을 딕셔너리로 만들어 목록에 추가
    "checked_at": now,             # 언제 점검했나
    "check": "루트 계정 MFA",       # 무엇을 점검했나
    "resource": "root",            # 어느 대상을 봤나
    "result": root_result,         # 통과/실패
    "reason": root_reason,         # 실패 이유
    "fix": root_fix,  # 조치 방법 (실패일 때만)
})

# ===== 점검 1-2: IAM 사용자 MFA =====
users = iam.list_users()["Users"]   # IAM 사용자 목록 받기 (리스트, 원소 하나 = 사용자 한 명의 딕셔너리)
raw["iam_users"] = users             # 원본 보관

for u in users:                                               # 사용자를 한 명씩 꺼냄
    name = u["UserName"]                                      # 그 사용자의 이름
    mfa = iam.list_mfa_devices(UserName=name)["MFADevices"]   # 이 사용자에 등록된 MFA 장치 목록 (없으면 빈 리스트)
    raw["mfa_" + name] = mfa                                  # 원본 보관 (키 이름 예: "mfa_test-user")

    # 콘솔(비밀번호) 로그인이 가능한 사용자인지 확인
    try:                                                      # 일단 시도해 보고
        iam.get_login_profile(UserName=name)                  # 로그인 프로필 조회 (콘솔 비밀번호가 설정돼 있는지만 확인, 비밀번호 값은 안 옴)
        console = True                                        # 에러 없이 왔으면 → 콘솔 로그인 가능
    except iam.exceptions.NoSuchEntityException:              # "그런 정보 없음" 에러가 나면
        console = False                                       # → 콘솔 로그인 불가 (코드 전용 계정)

    if console and len(mfa) == 0:                             # 콘솔 로그인이 되는데 MFA 장치가 0개면
        result = "FAIL"
        reason = "콘솔 로그인이 가능한데 MFA가 없음"
        fix = "사용자에게 MFA 등록"
    else:                                                     # 그 외(콘솔 없음, 또는 MFA 있음)
        result = "PASS"
        reason = ""
        fix = ""

    results.append({                     # 결과 한 줄 추가 (칸 구성은 점검 1-1과 동일)
        "checked_at": now,
        "check": "IAM 사용자 MFA",
        "resource": name,
        "result": result,
        "reason": reason,
        "fix": fix,
    })

# ---------- 점검 2: SSH(22) 전체 개방 보안그룹 ----------
sgs = ec2.describe_security_groups()["SecurityGroups"]   # 기본 리전(aws configure 설정, 현재 서울)의 보안그룹 목록 받기
raw["security_groups"] = sgs                              # 원본 보관

for sg in sgs:                        # 보안그룹을 하나씩 꺼냄
    open_ssh = False                  # 일단 '안 열려 있음'으로 시작, 조건에 걸리면 True로 바꿈
    for rule in sg["IpPermissions"]:  # 이 보안그룹의 인바운드(들어오는) 규칙을 하나씩 꺼냄
        proto = rule["IpProtocol"]          # 프로토콜: "tcp", "udp", 또는 "-1"(모든 프로토콜·모든 포트)
        start = rule.get("FromPort", 0)     # 허용 포트 범위의 시작 (칸이 없으면 0)
        end = rule.get("ToPort", 65535)     # 허용 포트 범위의 끝 (칸이 없으면 65535)
        if proto in ["tcp", "-1"] and start <= 22 <= end:   # TCP(또는 전체)이고, 22번이 범위 안에 들어가면
            for r in rule.get("IpRanges", []):       # 이 규칙이 허용하는 IPv4 출발지 목록
                if r["CidrIp"] == "0.0.0.0/0":       # 출발지가 '인터넷 전체(IPv4)'이면
                    open_ssh = True
            for r in rule.get("Ipv6Ranges", []):     # IPv6 출발지 목록
                if r["CidrIpv6"] == "::/0":          # 출발지가 '인터넷 전체(IPv6)'이면
                    open_ssh = True

    if open_ssh:                      # 규칙을 다 본 뒤, 하나라도 걸렸으면 실패
        result = "FAIL"
        reason = "SSH(22)가 인터넷 전체에 열려 있음"
        fix = "소스를 필요한 IP로 제한"
    else:
        result = "PASS"
        reason = ""
        fix = ""

    results.append({
        "checked_at": now,
        "check": "SSH 전체 개방",
        "resource": f"{sg['GroupId']} ({sg['GroupName']})",   # 예: "sg-0abc... (test-open-ssh)"
        "result": result,
        "reason": reason,
        "fix": fix,
    })

# ---------- 점검 3: GuardDuty (모든 리전) ----------
regions = ec2.describe_regions()["Regions"]   # 이 계정에서 쓸 수 있는 리전 목록 받기
for reg in regions:                            # 리전을 하나씩 꺼냄
    region = reg["RegionName"]                 # 리전 이름 (예: "ap-northeast-2")
    gd = boto3.client("guardduty", region_name=region)   # 그 리전의 GuardDuty 창구를 새로 만듦 (GuardDuty는 리전별 서비스)
    ids = gd.list_detectors()["DetectorIds"]   # 그 리전에 만들어진 탐지기(detector) ID 목록 (없으면 빈 리스트)
    raw["guardduty_" + region] = ids           # 원본 보관

    enabled = False                            # 일단 '꺼져 있음'으로 시작
    for d in ids:                              # 탐지기가 있으면 하나씩 확인
        if gd.get_detector(DetectorId=d)["Status"] == "ENABLED":   # 상태가 '활성'이면
            enabled = True

    if enabled:
        result = "PASS"
        reason = ""
        fix = ""
    else:                                      # 탐지기가 없거나 꺼져 있으면 실패
        result = "FAIL"
        reason = "이 리전에서 위협 탐지가 꺼져 있음"
        fix = "해당 리전 GuardDuty 활성화"

    results.append({
        "checked_at": now,
        "check": "GuardDuty 활성",
        "resource": region,
        "result": result,
        "reason": reason,
        "fix": fix,
    })

# ---------- 증적 저장 ----------
for r in results:                                  # 모든 결과 줄에
     r["checked_by"] = who["Arn"].split("/")[-1]    # 실행 계정 이름만 넣음 (예: security-auditor, 계정 ID는 빼기)

# 1) 원본 저장 (증거용, 손대지 않음)
with open(f"raw_{now}.json", "w", encoding="utf-8") as f:   # 'raw_점검시각.json' 파일을 쓰기 모드로 열기
    json.dump(raw, f,                 # raw 딕셔너리를 JSON 형식으로 파일에 쓰기
              ensure_ascii=False,     # 한글을 깨지지 않게 그대로 저장
              indent=2,               # 사람이 읽기 쉽게 들여쓰기
              default=str)            # JSON이 못 읽는 값(날짜 등)은 글자로 바꿔 저장

# 2) 리포트 저장 (사람이 보는 표)
with open(f"report_{now}.csv", "w", newline="", encoding="utf-8-sig") as f:   # utf-8-sig: 엑셀에서 한글이 안 깨지게
    writer = csv.DictWriter(f, fieldnames=[            # 딕셔너리를 칸 이름에 맞춰 쓰는 도구
        "checked_at", "checked_by", "check", "resource", "result", "reason", "fix"])
    writer.writeheader()          # 첫 줄에 칸 이름(제목 줄) 쓰기
    writer.writerows(results)     # results 목록의 딕셔너리를 한 줄씩 쓰기

# 3) 화면에 요약 출력
fails = [r for r in results if r["result"] == "FAIL"]   # results 중 실패만 골라 새 리스트로 (리스트 컴프리헨션)
print(f"점검 {len(results)}건 중 실패 {len(fails)}건")
for r in fails:                                        # 실패한 것만 한 줄씩 출력
    print("FAIL", r["check"], r["resource"])