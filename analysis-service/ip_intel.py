import ipaddress
import urllib.request
import urllib.error
import json
from datetime import datetime, timezone
from typing import Dict, Any, List

def analyze_ip_address(ip_str: str) -> Dict[str, Any]:
    cleaned = ip_str.strip().strip("[]()")
    
    result: Dict[str, Any] = {
        "ip": cleaned,
        "is_valid": False,
        "version": None,
        "is_public": False,
        "is_private": False,
        "is_loopback": False,
        "is_reserved": False,
        "geolocation": None,
        "notice": "IP geolocation describes approximate network infrastructure/ISP routing, not physical sender location."
    }

    try:
        ip_obj = ipaddress.ip_address(cleaned)
        result["is_valid"] = True
        result["version"] = ip_obj.version
        result["is_private"] = ip_obj.is_private
        result["is_loopback"] = ip_obj.is_loopback
        result["is_reserved"] = ip_obj.is_reserved or ip_obj.is_link_local
        result["is_public"] = ip_obj.is_global
        
        if not result["is_public"]:
            result["classification"] = "Non-globally routable IP address"
            return result
        
        result["classification"] = "Publicly Routable Host"
            
        # Use live telemetry only; hardcoded demo coordinates can misrepresent current IP routing.
        try:
            req = urllib.request.Request(
                f"https://ipwho.is/{cleaned}?fields=success,message,country,country_code,region,city,latitude,longitude,connection",
                headers={'User-Agent': 'SIH-Email-Threat-Forensics/1.0'}
            )
            with urllib.request.urlopen(req, timeout=2.5) as response:
                if response.status == 200:
                    data = json.loads(response.read().decode('utf-8'))
                    if not isinstance(data, dict):
                        raise ValueError("Geolocation provider returned an invalid response.")
                    latitude = data.get("latitude")
                    longitude = data.get("longitude")
                    if (
                        data.get("success") is True
                        and isinstance(latitude, (int, float))
                        and isinstance(longitude, (int, float))
                        and -90 <= latitude <= 90
                        and -180 <= longitude <= 180
                    ):
                        connection = data.get("connection") or {}
                        asn_value = connection.get("asn")
                        asn = (
                            str(asn_value)
                            if str(asn_value).upper().startswith("AS")
                            else f"AS{asn_value}" if asn_value else "Unknown ASN"
                        )
                        result["geolocation"] = {
                            "ip": cleaned,
                            "country": data.get("country", "Unknown"),
                            "country_code": data.get("country_code", "XX"),
                            "region": data.get("region", "Unknown"),
                            "city": data.get("city", "Unknown"),
                            "latitude": latitude,
                            "longitude": longitude,
                            "isp": connection.get("isp", "Unknown ISP"),
                            "asn": asn,
                            "org": connection.get("org", "Unknown"),
                            "source": "ipwho.is Live Telemetry",
                            "lookup_time": datetime.now(timezone.utc).isoformat(),
                            "is_suspicious": None
                        }
                        return result
                    result["lookup_error"] = data.get("message", "The geolocation provider returned no usable coordinates.")
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as error:
            result["lookup_error"] = str(error)
            
        result["geolocation"] = None
        result["status"] = "UNAVAILABLE"
        result["notice"] = "Live IP geolocation is unavailable. No location has been inferred or fabricated."
        result["lookup_time"] = datetime.now(timezone.utc).isoformat()
        
    except ValueError:
        result["is_valid"] = False
        result["error"] = "Invalid IP address syntax"
        
    return result

def analyze_hop_chain(hops: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    analyzed_hops = []
    for h in hops:
        hop_copy = dict(h)
        ip = h.get("ip")
        if ip:
            hop_copy["ip_analysis"] = analyze_ip_address(ip)
        else:
            hop_copy["ip_analysis"] = None
        analyzed_hops.append(hop_copy)
    return analyzed_hops
