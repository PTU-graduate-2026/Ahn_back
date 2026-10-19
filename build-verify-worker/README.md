# zcs-build-verify-worker 설치 가이드

저장소 없는 ZIP 프로젝트의 실제 빌드(npm install / mvn compile) 검증을 위한
격리 전용 워커. 반드시 프론트/백엔드와 분리된 세 번째 EC2에 설치.

## 1. EC2 인스턴스 생성 (AWS 콘솔)

1. 기존 백엔드 EC2가 어느 VPC에 있는지 먼저 확인: EC2 콘솔 → 인스턴스 → 백엔드 인스턴스 클릭 →
   "네트워킹" 탭에서 VPC ID, 서브넷, 프라이빗 IP 확인. **같은 VPC**로 새 인스턴스를 만들어야
   보안그룹으로 "백엔드 프라이빗 IP만 허용" 규칙이 의미가 있음.
2. EC2 콘솔 → 인스턴스 시작(Launch Instance)
   - 이름: `safelink-build-worker`
   - AMI: Ubuntu Server 22.04 LTS
   - 인스턴스 유형: `t3.micro` (프리티어면 `t2.micro`)
   - 키 페어: 기존 `safelink-key.pem` 재사용 가능(또는 새로 생성)
   - 네트워크 설정 → VPC: 1번에서 확인한 백엔드와 동일한 VPC/서브넷 선택
   - 퍼블릭 IP 자동 할당: 활성화(초기 SSH 접속·apt/docker 설치용)
   - 보안 그룹: 새로 생성 — `safelink-build-worker-sg`
     - 인바운드: SSH(22) → 소스 "내 IP"(작업용, 나중에 좁혀도 됨)
     - 인바운드: 커스텀 TCP(5000, 워커 API 포트) → 소스 "백엔드 EC2의 프라이빗 IP/32" 또는 백엔드 보안그룹
     - 그 외 인바운드 전부 없음
   - 스토리지: 20GB 이상(gp3) — Docker 이미지(Node/Maven/JDK)가 꽤 큼
   - IAM 역할: **연결하지 않음** (권한 없는 상태가 격리 전략의 핵심)
3. 인스턴스가 "running"이 되면 퍼블릭 IP / 프라이빗 IP를 적어둘 것.

## 2. 서버 기본 세팅 (SSH 접속 후)

```bash
ssh -i safelink-key.pem ubuntu@<퍼블릭IP>

sudo apt update && sudo apt upgrade -y

# Docker 설치
curl -fsSL https://get.docker.com | sudo sh
sudo usermod -aG docker ubuntu
# 여기까지 하고 한 번 재접속(그룹 반영)

# Node.js 설치 (워커 API 서버용)
curl -fsSL https://deb.nodesource.com/setup_20.x | sudo -E bash -
sudo apt install -y nodejs

# Squid 설치 (아웃바운드 화이트리스트 프록시)
sudo apt install -y squid

# 스왑 2GB 추가 (t3.micro는 RAM 1GB뿐이라 실제 프로젝트 npm install 시 OOM으로 죽음 - 실측 확인됨)
sudo fallocate -l 2G /swapfile
sudo chmod 600 /swapfile
sudo mkswap /swapfile
sudo swapon /swapfile
echo '/swapfile none swap sw 0 0' | sudo tee -a /etc/fstab
free -h   # Swap: 2.0Gi 로 잡혔는지 확인
```

## 3. Squid 설정 적용

이 폴더의 `squid/squid.conf`를 서버로 복사(scp) 후:

```bash
sudo cp squid.conf /etc/squid/squid.conf
sudo systemctl restart squid
sudo systemctl enable squid
```

도커 기본 브리지 대역이 `172.17.0.0/16`이 아니라면(`docker network inspect bridge`로 확인),
`squid.conf`의 `worker_net` ACL 값을 실제 대역으로 맞춰서 다시 배포할 것.

## 4. 워커 API 서비스 배포

이 `build-verify-worker/` 폴더 전체를 서버로 복사(scp/rsync) 후:

```bash
cd build-verify-worker
npm install
export WORKER_API_KEY="<임의의 긴 랜덤 문자열 — 백엔드와 공유>"
node server.js
```

정상적으로 계속 떠 있어야 하므로, 나중에 systemd 유닛이나 `pm2`로 등록해서
재부팅/크래시 시 자동 재시작되게 만들 것(지금은 최소 동작 확인 단계).

## 5. 필요한 도커 이미지 미리 pull (선택, 첫 요청 지연 줄이기용)

```bash
docker pull node:20-alpine
docker pull maven:3.9-eclipse-temurin-17
```

## 6. 동작 확인

```bash
curl http://localhost:5000/health
```

백엔드 EC2에서(프라이빗 네트워크 통해):

```bash
curl http://<워커의 프라이빗IP>:5000/health
```

이게 되면 백엔드 연동(Task #36) 붙일 준비 완료.

## 격리가 실제로 동작하는지 확인하는 법 (발표용 증거자료)

워커 서버에서 임의 컨테이너를 하나 띄워 화이트리스트 밖 도메인 접속을 시도해보고
막히는지 확인:

```bash
docker run --rm --add-host=host.docker.internal:host-gateway \
  -e HTTPS_PROXY=http://host.docker.internal:3128 \
  curlimages/curl curl -v https://example.com
```

Squid가 CONNECT를 거절해서 접속 실패가 떠야 정상. 반대로 아래는 성공해야 함:

```bash
docker run --rm --add-host=host.docker.internal:host-gateway \
  -e HTTPS_PROXY=http://host.docker.internal:3128 \
  curlimages/curl curl -v https://registry.npmjs.org
```
