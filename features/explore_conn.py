import sys
import polars as pl

path = sys.argv[1]
df = pl.read_ndjson(path)

# Distribution of connection states
print(df.group_by("conn_state").len().sort("len", descending=True))

# Per source, per 10-second window
windows = (
    df.with_columns((pl.col("ts") // 10 * 10).alias("window"))
    .group_by(["id.orig_h", "window"])
    .agg(
        pl.len().alias("flows"),
        pl.col("id.resp_p").n_unique().alias("unique_dst_ports"),
        pl.col("id.resp_h").n_unique().alias("unique_dst_hosts"),
        pl.col("conn_state").is_in(["S0", "REJ"]).mean().alias("failed_ratio"),
    )
    .sort("unique_dst_ports", descending=True)
)
print(windows)
