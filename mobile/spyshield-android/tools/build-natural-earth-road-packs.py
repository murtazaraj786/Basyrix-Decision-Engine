#!/usr/bin/env python3
"""Public Natural Earth generalized atlas -> BRM1. No live position inputs.
Requires pyshp 3.0.3. Use exact public source archives recorded below.
UK coverage is a British Isles bounding region incl. Great Britain and Northern Ireland;
world coverage is only major highways and coastline. This is NOT street/navigation data.
"""
import argparse, gzip, hashlib, io, json, struct, zipfile
from pathlib import Path
import shapefile

SOURCES = [
    ("roads", "https://naciscdn.org/naturalearth/10m/cultural/ne_10m_roads.zip"),
    ("coastline", "https://naciscdn.org/naturalearth/10m/physical/ne_10m_coastline.zip"),
]
EXPECTED_SHA256 = [
    "880b235383a1e1ccf33f4ea6f82b6755a2ffbce07e3974e412b43e88fe954ae9",
    "bfa04cdbcbef07ef90dfca1dabb48062eca29900a113df0f389303e255484017",
]
LEVELS = {"Major Highway":4, "Secondary Highway":3, "Road":2, "Beltway":3, "Bypass":3}
def delta(v):
    n=(v<<1)^(v>>31); out=bytearray()
    while n>=128: out.append((n&127)|128); n>>=7
    out.append(n); return out

def records(path, layer):
    with zipfile.ZipFile(path) as z:
        prefix="ne_10m_"+layer
        reader=shapefile.Reader(shp=io.BytesIO(z.read(prefix+".shp")),dbf=io.BytesIO(z.read(prefix+".dbf")))
        version=z.read(prefix+".VERSION.txt").decode().strip()
        for rec in reader.iterShapeRecords():
            yield version,rec

def derive(roads,coast,out,region):
    # Fixed general regional envelope, never user's position. Includes Ireland and nearby coast.
    uk=region=="uk"
    lines=[];versions={}
    for (layer,url),path in zip(SOURCES,(roads,coast)):
        for version,rec in records(path,layer):
            versions[layer]=version
            s=rec.shape
            if uk:
                x,y,X,Y=s.bbox
                if X < -11 or x > 3 or Y < 49 or y > 61: continue
            kind=0 if layer=="coastline" else LEVELS.get(rec.record.as_dict().get("type"))
            if kind is None or (not uk and kind not in (0,4)): continue
            name="" if kind==0 else (rec.record.as_dict().get("label") or rec.record.as_dict().get("name") or "")
            raw=str(name).strip().encode("utf8")[:96].decode("utf8","ignore").encode("utf8")
            if not uk: raw=b""
            parts=list(s.parts)+[len(s.points)]
            # Split at dateline and drop runs outside fixed UK envelope. World atlas generalized
            # further to ~0.01 degree to reflect overview scale and bound the packaged bytes.
            precision=100000 if uk else 100
            for start,end in zip(parts,parts[1:]):
                points=[]
                def flush():
                    if len(points)>1: lines.append((kind,raw,points.copy()))
                    points.clear()
                for lon,lat in s.points[start:end]:
                    if uk and not (-11<=lon<=3 and 49<=lat<=61): flush(); continue
                    p=(round(lat*precision)*(100000//precision),round(lon*precision)*(100000//precision))
                    if points and abs(p[1]-points[-1][1])>18_000_000: flush()
                    if not points or p!=points[-1]: points.append(p)
                    if len(points)==65535: last=points[-1];flush();points.append(last)
                flush()
    payload=bytearray(b"BRM1")+struct.pack(">I",len(lines))
    pts=0
    for kind,raw,points in lines:
        pts+=len(points);payload+=struct.pack(">BHH",kind,len(raw),len(points))+raw
        lat,lon=points[0];payload+=struct.pack(">ii",lat,lon)
        for a,b in points[1:]:
            payload+=delta(a-lat)+delta(b-lon);lat,lon=a,b
    compressed=gzip.compress(payload,compresslevel=9,mtime=0)
    assert 0<len(lines)<=100_000 and pts<=2_000_000 and len(compressed)<=2_000_000
    meta={"format":"BRM1","region":region,"coverage":"British Isles generalized major roads and coastlines (GB + NI + Ireland and nearby coast)" if uk else "World generalized major highways and coastlines only", "sources":[{"url":url,"version":versions[layer],"sha256":hashlib.sha256(path.read_bytes()).hexdigest()} for (layer,url),path in zip(SOURCES,(roads,coast))],"attribution":"Made with Natural Earth","license":"Public domain","license_url":"https://www.naturalearthdata.com/about/terms-of-use/","scale":"1:10m overview, not for street-level or navigation","line_count":len(lines),"point_count":pts,"compressed_sha256":hashlib.sha256(compressed).hexdigest(),"compressed_bytes":len(compressed),"asset":"roads.brm.gz"}
    dest=out/region;dest.mkdir(parents=True,exist_ok=True)
    (dest/"roads.brm.gz").write_bytes(compressed)
    (dest/"metadata.json").write_text(json.dumps(meta,indent=2)+"\n")
    print(json.dumps(meta,indent=2))
if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("roads",type=Path);p.add_argument("coast",type=Path);p.add_argument("output",type=Path)
    args=p.parse_args()
    for path,expected in zip((args.roads,args.coast),EXPECTED_SHA256):
        if hashlib.sha256(path.read_bytes()).hexdigest()!=expected: raise ValueError("Unreviewed source archive")
    for region in ("uk","world"):derive(args.roads,args.coast,args.output,region)
