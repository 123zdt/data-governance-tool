import asyncio
import httpx
import logging
import warnings
import json
import traceback

warnings.filterwarnings("ignore", message="Unverified HTTPS request")
logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("WangdunK01")

class WangdunK01Client:
    def __init__(self, host_ip: str, username: str = "apiuser", password: str = "ApiUser!"):
        if not host_ip.startswith("http"):
            host_ip = f"https://{host_ip}"
        self.base_url = host_ip.rstrip("/")
        self.username = username
        self.password = password
        self.token = None
        self.client = httpx.AsyncClient(verify=False, timeout=20.0)

    def _get_headers(self) -> dict:
        if not self.token:
            return {"Content-Type": "application/json"}
        return {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {self.token}" 
        }

    async def login(self) -> bool:
        url = f"{self.base_url}/api/cms/user/login"
        payload = {"username": self.username, "password": self.password}
        logger.info(f"[*] 正在尝试登录网盾K01管理平台: {url}")
        
        try:
            resp = await self.client.post(url, json=payload)
            resp.raise_for_status()
            data = resp.json()
            
            if "token" in data and "access_token" in data["token"]:
                self.token = data["token"]["access_token"]
                logger.info("✅ 登录网盾K01成功，已获取 Access Token。")
                return True
            else:
                logger.error(f"❌ 登录彻底失败，未获取到Token，返回信息: {data}")
                return False
        except Exception as e:
            logger.error(f"❌ 登录请求异常: {e}")
            return False

    async def logout(self):
        if not self.token: return
        url = f"{self.base_url}/api/cms/user/logout"
        try:
            await self.client.post(url, json={"logout_type": "actively"}, headers=self._get_headers())
            logger.info("👋 已安全退出网盾K01会话。")
        except:
            pass

    async def close(self):
        await self.client.aclose()

    # ==================== 1. 批量查询：受控主机外联 ====================
    async def _query_single_sip(self, sem: asyncio.Semaphore, sip: str) -> dict:
        url = f"{self.base_url}/api/v1/logsystem/outgoing/analysis/detail"
        payload = {"r_sip": sip}
        async with sem:
            try:
                resp = await self.client.post(url, json=payload, headers=self._get_headers())
                return {"sip": sip, "status": "success", "data": resp.json()}
            except Exception as e:
                return {"sip": sip, "status": "error", "msg": str(e)}

    async def batch_query_outgoing_logs(self, sip_list: list, max_concurrency: int = 5) -> list:
        if not self.token:
            if not await self.login(): return []
        sem = asyncio.Semaphore(max_concurrency)
        tasks = [self._query_single_sip(sem, sip) for sip in sip_list]
        return await asyncio.gather(*tasks)

    # ==================== 2. 批量查询：威胁情报溯源 ====================
    async def _query_single_threat(self, sem: asyncio.Semaphore, host: str) -> dict:
        url = f"{self.base_url}/api/v1/threatintelligence/api/traceability"
        payload = {"host": host, "count": 10}
        async with sem:
            try:
                resp = await self.client.post(url, json=payload, headers=self._get_headers())
                return {"host": host, "status": "success", "data": resp.json()}
            except Exception as e:
                return {"host": host, "status": "error", "msg": str(e)}

    async def batch_trace_threats(self, host_list: list, max_concurrency: int = 5) -> list:
        if not self.token:
            if not await self.login(): return []
        sem = asyncio.Semaphore(max_concurrency)
        tasks = [self._query_single_threat(sem, host) for host in host_list]
        return await asyncio.gather(*tasks)


# ==============================================================================
# 本地测试模块
# ==============================================================================
# ==============================================================================
# 本地测试模块
# ==============================================================================
async def main():
    wd_client = WangdunK01Client(
        host_ip="10.2.17.219", 
        username="apiuser", 
        password="K01Admin!1" 
    )
    
    test_internal_ips = ["192.168.66.103", "192.168.66.104", "172.24.1.209"]
    test_external_hosts = ["1.1.1.1", "34.187.210.221", "slong.help", "likk2027bing.com"]

    try:
        login_ok = await wd_client.login()
        if not login_ok:
            return

        print("\n" + "="*60)
        print("1. [内网] 受控外联排查")
        print("="*60)
        outgoing_results = await wd_client.batch_query_outgoing_logs(test_internal_ips)
        for res in outgoing_results:
            sip = res['sip']
            if res['status'] == 'success':
                success_flag = res['data'].get('success')
                if success_flag:
                    data_list = res['data'].get('detail', {}).get('list', [])
                    print(f"👉 内网主机 {sip: <15} | 发现 {len(data_list)} 条异常外联记录")
                else:
                    print(f"❌ 查询 {sip} 失败，网盾返回: {res['data'].get('msg')}")
            else:
                print(f"❌ 查询 {sip} 失败: {res.get('msg')}")

        print("\n" + "="*60)
        print("2. [外网] 威胁情报深度溯源")
        print("="*60)
        threat_results = await wd_client.batch_trace_threats(test_external_hosts)
        
        for res in threat_results:
            host = res['host']
            
            if res['status'] == 'success':
                success_flag = res['data'].get('success')
                if not success_flag:
                    print(f"❌ 溯源 {host} 失败，网盾返回: {res['data'].get('msg')}")
                    continue

                inner_data = res['data'].get('data', {})
                base_info = inner_data.get('base_info', {})
                location = base_info.get('geoLocation', '未知')
                
                # 专门提取 descriptors 的全能函数
                def extract_tags(source_data):
                    extracted = []
                    # 兼容新版结构 (dict 里的 descriptors)
                    if isinstance(source_data, dict):
                        desc_list = source_data.get('descriptors', [])
                    # 兼容老版结构 (直接是 list)
                    elif isinstance(source_data, list):
                        desc_list = source_data
                    else:
                        return extracted

                    for item in desc_list:
                        if not isinstance(item, dict): continue
                        if item.get("isEmpty") is True: continue # 跳过没有数据的供应商
                        
                        # 扒出所有维度的罪证
                        tags = item.get('intelligenceTags', [])
                        threat_types = item.get('intelligenceThreatTypes', [])
                        families = item.get('internetIntelligenceMalwareFamilyNames', [])
                        teams = item.get('intelligenceTeamBehind', [])
                        
                        for attr in [tags, threat_types, families, teams]:
                            if isinstance(attr, list):
                                extracted.extend([str(x) for x in attr if x])
                            elif isinstance(attr, str):
                                extracted.append(attr)
                    return extracted

                # 分别从 attack 和 outgoing 模块提取
                threat_tags = []
                threat_tags.extend(extract_tags(inner_data.get('attack')))
                threat_tags.extend(extract_tags(inner_data.get('outgoing')))

                # 列表去重，过滤空值
                threat_tags = list(dict.fromkeys([t.strip() for t in threat_tags if t and t != 'None']))
                
                if threat_tags:
                    tag_str = " | ".join(threat_tags)
                    is_malicious = "⚠️ 高危恶意资产"
                else:
                    tag_str = "未见明显安全标签"
                    is_malicious = "✅ 暂无异常"

                print(f"🌍 目标: {host: <20}")
                print(f"   ├─ 归属地域: {location}")
                print(f"   ├─ 威胁研判: {is_malicious}")
                print(f"   └─ 命中情报: {tag_str}")
                print("-" * 50)
                
            else:
                print(f"❌ 网络请求 {host} 失败: {res.get('msg')}")

    finally:
        await wd_client.logout()
        await wd_client.close()

if __name__ == "__main__":
    import traceback
    try:
        asyncio.run(main())
    except Exception as e:
        print("\n[!] 脚本运行发生异常:")
        traceback.print_exc()
