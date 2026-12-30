#!/usr/bin/env python3
"""Derive a compact redistributable ODbL road/coastline pack from the public whole Mauritius PBF.
No private user location, bbox selection or runtime services. Requires osmium==4.2.0."""
import argparse, gzip, hashlib, json, struct
from pathlib import Path
import osmium

SOURCE = "https://download.geofabrik.de/africa/mauritius-latest.osm.pbf"
LEVELS = {
    "motorway": 4, "motorway_link": 4, "trunk": 4, "trunk_link": 4,
    "primary": 3, "primary_link": 3, "secondary": 3, "secondary_link": 3,
    "tertiary": 2, "tertiary_link": 2, "residential": 1, "living_street": 1,
    "unclassified": 1, "service": 1, "road": 1, "track": 1,
}
def varint(v):
    v = (v << 1) ^ (v >> 31)
    out = bytearray()
    while v >= 128:
        out.append((v & 127) | 128); v >>= 7
    out.append(v)
    return out

class Roads(osmium.SimpleHandler):
    def __init__(self):
        super().__init__(); self.lines=[]; self.skipped=0
    def way(self,w):
        kind = 0 if w.tags.get("natural") == "coastline" else LEVELS.get(w.tags.get("highway"))
        if kind is None or w.tags.get("area") == "yes": return
        points=[]
        try:
            for node in w.nodes:
                if not node.location.valid(): raise ValueError()
                p=(round(node.location.lat*100_000), round(node.location.lon*100_000))
                if not points or p != points[-1]: points.append(p)
        except (ValueError, osmium.InvalidLocationError):
            self.skipped+=1; return
        if len(points)<2 or len(points)>65535: return
        # Keep all quantized geometry. Names only for mapped major/residential streets.
        name=(w.tags.get("name") or "").strip()
        raw=name.encode("utf-8")[:96]
        raw=raw.decode("utf-8","ignore").encode("utf-8")
        self.lines.append((int(w.id),kind,raw,points))

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("pbf",type=Path)
    parser.add_argument("output",type=Path)
    args=parser.parse_args()
    digest=hashlib.sha256(args.pbf.read_bytes()).hexdigest()
    with osmium.io.Reader(str(args.pbf)) as reader:
        stamp=reader.header().get("osmosis_replication_timestamp")
    h=Roads(); h.apply_file(str(args.pbf),locations=True,idx="flex_mem")
    h.lines.sort(key=lambda x:x[0])
    payload=bytearray(b"BRM1")+struct.pack(">I",len(h.lines))
    for _,kind,name,points in h.lines:
        payload+=struct.pack(">BHH",kind,len(name),len(points))+name
        lat,lon=points[0];payload+=struct.pack(">ii",lat,lon)
        for p in points[1:]:
            payload+=varint(p[0]-lat)+varint(p[1]-lon)
            lat,lon=p
    compressed=gzip.compress(payload,compresslevel=9,mtime=0)
    args.output.mkdir(parents=True,exist_ok=True)
    (args.output/"roads.brm.gz").write_bytes(compressed)
    metadata={
        "format":"BRM1","source":SOURCE,"source_sha256":digest,"source_replication_timestamp":stamp,
        "attribution":"© OpenStreetMap contributors","license":"ODbL 1.0","license_url":"https://opendatacommons.org/licenses/odbl/1-0/",
        "copyright_url":"https://www.openstreetmap.org/copyright","coverage":"Whole Mauritius Geofabrik country extract; road classes and coastlines only",
        "line_count":len(h.lines),"skipped_invalid":h.skipped,"compressed_sha256":hashlib.sha256(compressed).hexdigest(),
        "compressed_bytes":len(compressed),"asset":"roads.brm.gz",
    }
    (args.output/"metadata.json").write_text(json.dumps(metadata,indent=2,ensure_ascii=False)+"\n")
    print(json.dumps(metadata,indent=2,ensure_ascii=False))
if __name__=="__main__":main()
