package com.tim.xrscriptcapture;

import android.content.ContentValues;
import android.content.Context;
import android.database.Cursor;
import android.database.sqlite.SQLiteDatabase;
import android.database.sqlite.SQLiteOpenHelper;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * v2.0.18：抓取索引的 App 私有 SQLite 库。
 *
 * 背景：抓取目录 24,470 个文件 / 约 159MB 时，主页每次 reload 都要全量扫
 * 目录（listFiles + scanDir 并未索引文件 + 排序）并解析最多 2,000 行索引，
 * 列表卡顿。改成数据库后：
 *
 * - 抓取写入路径完全不动（仍是支付宝进程里的 CaptureStore 写内容文件 +
 *   追加 index.jsonl）。本库只读 index.jsonl，不碰抓取逻辑。
 * - 库只在 App 自身进程用（getDatabasePath 的私有路径），绝不放到抓取
 *   目录里跨进程共享（不同 UID、WAL 写权限、FUSE/mmap 不可靠、进程被杀
 *   中途事务风险）。
 * - 导入是增量的：按每个索引文件记字节偏移，只读新增的行；文件被轮转 /
 *   截断（长度小于已记偏移）时从头重导。
 * - 列表 / 筛选 / 搜索 / 分页全部走 SQL（ORDER BY time DESC + LIMIT/OFFSET），
 *   不再每轮解析索引、建 Entry、排序。
 * - 目录里未进索引的文件（.dis.txt 从 VM 推回、本机解码产物等）不再每轮
 *   并入列表；由设置页“重新扫描目录”一次性对账（见 rescanDirectory）。
 * - 占用字节数用 meta 表缓存：导入时按新增条目累加；首次 / 重扫时全量算。
 */
public class CaptureIndexDb extends SQLiteOpenHelper {

    private static final String DB_NAME = "capture_index.db";
    private static final int DB_VERSION = 1;

    private static final String TABLE_ENTRIES = "entries";
    private static final String TABLE_META = "meta";

    /** 内容文件名（目录内唯一）+ 所属索引文件，联合主键。同一文件可能同时在
     * 当前索引与某个归档索引里出现（轮转前已记过），两边都要能查到。 */
    private static final String COL_FILE = "file";
    private static final String COL_INDEX_FILE = "index_file";
    private static final String COL_MD5 = "md5";
    private static final String COL_TIME = "time";
    private static final String COL_TIME_STR = "time_str";
    private static final String COL_HOOK = "hook";
    private static final String COL_NAME = "name";
    private static final String COL_SIZE = "size";
    private static final String COL_KIND = "kind";
    /** 业务标签（由名字算出，供筛选列用）。 */
    private static final String COL_BUSINESS = "business";
    /** 接口短名（仅 rpc/mtop 有，供筛选列用）。 */
    private static final String COL_API = "api";
    /** 完整标签数组，\u0001 连接（标签本身不含该字符）。 */
    private static final String COL_TAGS = "tags";

    private static final String META_OFFSET_PREFIX = "offset:";
    private static final String META_LINES_PREFIX = "lines:";
    private static final String META_DIR_BYTES = "dir_bytes";
    /** v2.0.59：无文件索引行（file 空）此前导入时整行丢弃，四件套
     * （xr40sealed）从没进过界面库，「XR脚本」恒 0 条。修复后每个索引
     * 文件一次性从头重导回填，标志按索引文件名记。 */
    private static final String META_INDEX_ONLY_PREFIX = "indexonly_v1:";
    /** 无文件行的合成主键前缀（含 /，目录对账自动跳过；查询时还原为空）。 */
    private static final String INDEX_ONLY_FILE_PREFIX = "index-only/";

    /** 抓取目录里不是抓取内容的文件（与旧 scanDir 的跳过名单一致）。 */
    private static final String[] SKIP_NAMES = {
            "index.jsonl", "status.log", "capture_settings.json", "hooks.json",
            "hook_status.json", "upload_settings.json", "sealed_forced.txt",
            "uploaded_md5.txt", "upload_pending.txt", "dir_bytes.txt"
    };

    private static volatile CaptureIndexDb instance;

    public static CaptureIndexDb getInstance(Context context) {
        if (instance == null) {
            synchronized (CaptureIndexDb.class) {
                if (instance == null) {
                    instance = new CaptureIndexDb(context.getApplicationContext());
                }
            }
        }
        return instance;
    }

    private CaptureIndexDb(Context context) {
        super(context, DB_NAME, null, DB_VERSION);
    }

    @Override
    public void onCreate(SQLiteDatabase db) {
        db.execSQL("CREATE TABLE " + TABLE_ENTRIES + " ("
                + COL_FILE + " TEXT NOT NULL,"
                + COL_INDEX_FILE + " TEXT NOT NULL,"
                + COL_MD5 + " TEXT,"
                + COL_TIME + " INTEGER,"
                + COL_TIME_STR + " TEXT,"
                + COL_HOOK + " TEXT,"
                + COL_NAME + " TEXT,"
                + COL_SIZE + " INTEGER,"
                + COL_KIND + " TEXT,"
                + COL_BUSINESS + " TEXT,"
                + COL_API + " TEXT,"
                + COL_TAGS + " TEXT,"
                + "PRIMARY KEY (" + COL_FILE + ", " + COL_INDEX_FILE + "))");
        db.execSQL("CREATE INDEX idx_entries_index_time ON " + TABLE_ENTRIES
                + " (" + COL_INDEX_FILE + ", " + COL_TIME + " DESC)");
        db.execSQL("CREATE TABLE " + TABLE_META + " ("
                + "key TEXT PRIMARY KEY, value TEXT)");
    }

    @Override
    public void onUpgrade(SQLiteDatabase db, int oldVersion, int newVersion) {
        // v1 只有一个版本；以后升级在这里做迁移，不丢已导入的索引。
        db.execSQL("DROP TABLE IF EXISTS " + TABLE_ENTRIES);
        db.execSQL("DROP TABLE IF EXISTS " + TABLE_META);
        onCreate(db);
    }

    // ================= 增量导入 =================

    /** 增量导入一个索引文件（当前 index.jsonl 或某个归档 index-*.jsonl）。
     * 返回本次新入库的行数；文件不存在或读失败返回 -1。幂等：中途被杀下次
     * 重导，同一行按主键去重，不会重复。 */
    public int importIndex(File indexFile) {
        if (indexFile == null || !indexFile.exists()) {
            return -1;
        }
        String indexName = indexFile.getName();
        SQLiteDatabase db = getWritableDatabase();
        long offset = getMetaLong(db, META_OFFSET_PREFIX + indexName, 0);
        long fileLen = indexFile.length();
        // v2.0.59 一次性回填：旧版把 file 空的行丢弃且偏移已越过它们，
        // 不从头重导就永远补不回来（四件套「XR脚本」0 条的根因）。
        boolean backfill = getMetaLong(db, META_INDEX_ONLY_PREFIX + indexName, 0) == 0;
        boolean reset = fileLen < offset || backfill;
        if (reset) {
            // 文件被轮转 / 截断 / 替换：旧行已失效，从头重导。
            offset = 0;
            db.delete(TABLE_ENTRIES, COL_INDEX_FILE + "=?",
                    new String[]{indexName});
            putMeta(db, META_LINES_PREFIX + indexName, "0");
            // 旧行删了，它们的字节数没法逐个扣——把目录占用置为“未算”，
            // 下次 reload 会走 rescanDirectory 从磁盘重算，不会越算越大。
            putMeta(db, META_DIR_BYTES, "-1");
        }
        long linesBefore = getMetaLong(db, META_LINES_PREFIX + indexName, 0);
        int newRows = 0;
        long newBytes = 0;
        long linesRead = 0;
        try {
            FileInputStream in = new FileInputStream(indexFile);
            try {
                long skipped = 0;
                while (skipped < offset) {
                    long n = in.skip(offset - skipped);
                    if (n <= 0) {
                        break;
                    }
                    skipped += n;
                }
                BufferedReader r = new BufferedReader(
                        new InputStreamReader(in, StandardCharsets.UTF_8));
                db.beginTransaction();
                try {
                    String line;
                    int batch = 0;
                    while ((line = r.readLine()) != null) {
                        line = line.trim();
                        if (line.isEmpty()) {
                            continue;
                        }
                        linesRead++;
                        ContentValues v = parseIndexLineToValues(line, indexName);
                        if (v == null) {
                            continue;
                        }
                        long rowId = db.insertWithOnConflict(TABLE_ENTRIES, null, v,
                                SQLiteDatabase.CONFLICT_IGNORE);
                        if (rowId >= 0) {
                            newRows++;
                            Long sz = v.getAsLong(COL_SIZE);
                            if (sz != null) {
                                newBytes += sz.longValue();
                            }
                        }
                        if (++batch >= 500) {
                            db.setTransactionSuccessful();
                            db.endTransaction();
                            db.beginTransaction();
                            batch = 0;
                        }
                    }
                    db.setTransactionSuccessful();
                } finally {
                    db.endTransaction();
                }
            } finally {
                try {
                    in.close();
                } catch (Exception ignored) {
                }
            }
        } catch (Exception ignored) {
            return -1;
        }
        // 偏移与行数只有整轮读完才推进；中途失败时下次从旧偏移重导（幂等）。
        putMeta(db, META_OFFSET_PREFIX + indexName, Long.toString(fileLen));
        putMeta(db, META_LINES_PREFIX + indexName,
                Long.toString(reset ? linesRead : linesBefore + linesRead));
        putMeta(db, META_INDEX_ONLY_PREFIX + indexName, "1");
        if (newBytes > 0) {
            long dirBytes = getMetaLong(db, META_DIR_BYTES, -1);
            if (dirBytes >= 0) {
                putMeta(db, META_DIR_BYTES, Long.toString(dirBytes + newBytes));
            }
        }
        return newRows;
    }

    /** 某索引文件的总行数（导入时累计）；从未导入过返回 -1。 */
    public long totalLines(String indexName) {
        SQLiteDatabase db = getReadableDatabase();
        return getMetaLong(db, META_LINES_PREFIX + indexName, -1);
    }

    /** 缓存的目录占用字节数；从未算过返回 -1（首次由 rescanDirectory 算）。 */
    public long dirBytes() {
        SQLiteDatabase db = getReadableDatabase();
        return getMetaLong(db, META_DIR_BYTES, -1);
    }

    /** 只重算目录占用字节数（按分类清空后用）：只扫一遍目录文件求和，
     * 不碰索引表，比 rescanDirectory 轻得多。 */
    public void updateDirBytes(File dir) {
        if (dir == null) {
            return;
        }
        // 2026-12-20：递归全目录（日期子目录 + sealed/），旧版只数顶层。
        // 实测值顺带写成容量计数的新一代，支付宝进程立刻能采用，
        // 按分类清空后不用重启、不用等校准就恢复抓取。
        long total = CaptureStore.scanDirBytesRecursive(dir);
        CaptureStore.resetCapacityCounter(total);
        SQLiteDatabase db = getWritableDatabase();
        db.beginTransaction();
        try {
            putMeta(db, META_DIR_BYTES, Long.toString(total));
            db.setTransactionSuccessful();
        } finally {
            db.endTransaction();
        }
    }

    // ================= 查询 =================

    /** 筛选条件：四个维度（业务 / 类型 / 来源 / 接口）各自一组选中值，
     * 为空表示该维不过滤；search 为全文子串（名字/hook/文件名），为空不过滤。 */
    public static final class Filter {
        public Set<String> business;
        public Set<String> types;
        public Set<String> sources;
        public Set<String> apis;
        public String search;
    }

    /** 按条件查一页（time 倒序）。offset/limit 供“加载更多”用。 */
    public List<MainActivity.Entry> queryEntries(String indexFile, Filter filter,
                                                 int offset, int limit) {
        List<MainActivity.Entry> out = new ArrayList<>();
        StringBuilder sql = new StringBuilder();
        List<String> args = new ArrayList<>();
        sql.append("SELECT ").append(COL_HOOK).append(", ").append(COL_NAME)
                .append(", ").append(COL_FILE).append(", ").append(COL_TIME_STR)
                .append(", ").append(COL_TIME).append(", ").append(COL_SIZE)
                .append(", ").append(COL_KIND).append(", ").append(COL_TAGS)
                .append(" FROM ").append(TABLE_ENTRIES);
        buildWhere(sql, args, indexFile, filter);
        sql.append(" ORDER BY ").append(COL_TIME).append(" DESC");
        sql.append(" LIMIT ? OFFSET ?");
        args.add(Integer.toString(limit));
        args.add(Integer.toString(offset));
        SQLiteDatabase db = getReadableDatabase();
        Cursor c = null;
        try {
            c = db.rawQuery(sql.toString(), args.toArray(new String[0]));
            while (c.moveToNext()) {
                MainActivity.Entry e = new MainActivity.Entry();
                e.hook = c.getString(0);
                e.name = c.getString(1);
                e.file = c.getString(2);
                if (e.file != null && e.file.startsWith(INDEX_ONLY_FILE_PREFIX)) {
                    // 合成主键只供入库去重，界面上仍是无文件记录（点开看详情）。
                    e.file = "";
                }
                e.timeStr = c.getString(3);
                e.time = c.isNull(4) ? 0 : c.getLong(4);
                e.size = c.isNull(5) ? 0 : c.getLong(5);
                e.kind = c.getString(6);
                String tags = c.getString(7);
                e.tags = (tags == null || tags.isEmpty())
                        ? new String[0] : tags.split("\u0001");
                out.add(e);
            }
        } finally {
            if (c != null) {
                c.close();
            }
        }
        return out;
    }

    /** 按条件计数（分页总数 / 统计用）。 */
    public int countEntries(String indexFile, Filter filter) {
        StringBuilder sql = new StringBuilder();
        List<String> args = new ArrayList<>();
        sql.append("SELECT COUNT(*) FROM ").append(TABLE_ENTRIES);
        buildWhere(sql, args, indexFile, filter);
        SQLiteDatabase db = getReadableDatabase();
        Cursor c = null;
        try {
            c = db.rawQuery(sql.toString(), args.toArray(new String[0]));
            if (c.moveToFirst()) {
                return c.getInt(0);
            }
            return 0;
        } finally {
            if (c != null) {
                c.close();
            }
        }
    }

    /** 某索引下各 kind 的条数（顶部 HTTP / 小程序统计、类型芯片计数用）。 */
    public Map<String, Integer> countByKind(String indexFile) {
        Map<String, Integer> out = new HashMap<>();
        SQLiteDatabase db = getReadableDatabase();
        Cursor c = null;
        try {
            c = db.rawQuery("SELECT " + COL_KIND + ", COUNT(*) FROM " + TABLE_ENTRIES
                    + " WHERE " + COL_INDEX_FILE + "=? GROUP BY " + COL_KIND,
                    new String[]{indexFile});
            while (c.moveToNext()) {
                String kind = c.getString(0);
                out.put(kind == null ? "" : kind, c.getInt(1));
            }
        } finally {
            if (c != null) {
                c.close();
            }
        }
        return out;
    }

    /** 某索引下某一列的分组计数（筛选面板各维度的可选值 + 条数）。 */
    public Map<String, Integer> countByColumn(String indexFile, String column) {
        Map<String, Integer> out = new HashMap<>();
        String col;
        if (COL_BUSINESS.equals(column)) {
            col = COL_BUSINESS;
        } else if (COL_KIND.equals(column)) {
            col = COL_KIND;
        } else if (COL_HOOK.equals(column)) {
            col = COL_HOOK;
        } else if (COL_API.equals(column)) {
            col = COL_API;
        } else {
            return out;
        }
        SQLiteDatabase db = getReadableDatabase();
        Cursor c = null;
        try {
            c = db.rawQuery("SELECT " + col + ", COUNT(*) FROM " + TABLE_ENTRIES
                    + " WHERE " + COL_INDEX_FILE + "=? AND " + col + " IS NOT NULL"
                    + " AND " + col + " <> '' GROUP BY " + col,
                    new String[]{indexFile});
            while (c.moveToNext()) {
                out.put(c.getString(0), c.getInt(1));
            }
        } finally {
            if (c != null) {
                c.close();
            }
        }
        return out;
    }

    private void buildWhere(StringBuilder sql, List<String> args,
                            String indexFile, Filter filter) {
        sql.append(" WHERE ").append(COL_INDEX_FILE).append("=?");
        args.add(indexFile);
        if (filter != null) {
            appendIn(sql, args, COL_BUSINESS, filter.business);
            appendIn(sql, args, COL_KIND, filter.types);
            appendIn(sql, args, COL_HOOK, filter.sources);
            appendIn(sql, args, COL_API, filter.apis);
            if (filter.search != null && !filter.search.trim().isEmpty()) {
                String q = escapeLike(filter.search.trim());
                sql.append(" AND (").append(COL_NAME).append(" LIKE ? ESCAPE '\\'")
                        .append(" OR ").append(COL_HOOK).append(" LIKE ? ESCAPE '\\'")
                        .append(" OR ").append(COL_FILE).append(" LIKE ? ESCAPE '\\'")
                        .append(")");
                String like = "%" + q + "%";
                args.add(like);
                args.add(like);
                args.add(like);
            }
        }
    }

    private void appendIn(StringBuilder sql, List<String> args,
                          String column, Set<String> values) {
        if (values == null || values.isEmpty()) {
            return;
        }
        sql.append(" AND ").append(column).append(" IN (");
        boolean first = true;
        for (String v : values) {
            if (!first) {
                sql.append(",");
            }
            first = false;
            sql.append("?");
            args.add(v);
        }
        sql.append(")");
    }

    private static String escapeLike(String s) {
        return s.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_");
    }

    // ================= 目录对账（设置页“重新扫描目录”） =================

    /** 全量对账一次：删掉文件已不存在的库行；把目录里未进索引的文件
     * （.dis.txt 推回、本机解码产物等）按当前索引补进库；重算占用字节数。
     * 返回 "added/removed"（如 "12/3"）；目录不存在返回 null。
     * 只在用户主动点“重新扫描目录”时跑，不在每次 reload 跑。 */
    public String rescanDirectory(File dir) {
        if (dir == null || !dir.exists()) {
            return null;
        }
        // 2026-12-20：顶层平铺 + 日期子目录，键是相对路径，与 index 的
        // file 字段同口径。占用走递归全目录（含 sealed/）。
        java.util.LinkedHashMap<String, File> diskFiles =
                CaptureStore.listTopAndDatedFiles(dir);
        Set<String> onDisk = new HashSet<>(diskFiles.keySet());
        long dirBytes = CaptureStore.scanDirBytesRecursive(dir);
        SQLiteDatabase db = getWritableDatabase();
        int removed = 0;
        int added = 0;
        db.beginTransaction();
        try {
            // 删文件已不存在的行，以及现在属于跳过名单的行（全索引口径）。
            Cursor c = db.query(TABLE_ENTRIES,
                    new String[]{COL_FILE, COL_INDEX_FILE}, null, null, null, null, null);
            try {
                while (c.moveToNext()) {
                    String file = c.getString(0);
                    String indexFile = c.getString(1);
                    // v2.0.46：index-only 行（file 空，如 trigger/xr40sealed 事件）
                    // 与子目录文件（sealed/ 密文密钥，file 含 /）不参与顶层对账，
                    // 旧版会把它们当“文件已不存在”误删。
                    // 2026-12-20：日期子目录的相对路径是例外——diskFiles 里
                    // 有它们，参与对账才能清掉已删文件的脏行。
                    if (file == null || file.isEmpty()
                            || (file.contains("/") && !CaptureStore.isDatedRelPath(file))) {
                        continue;
                    }
                    if (!onDisk.contains(file)
                            || isSkipFile(file.substring(file.lastIndexOf('/') + 1))) {
                        removed += db.delete(TABLE_ENTRIES,
                                COL_FILE + "=? AND " + COL_INDEX_FILE + "=?",
                                new String[]{file, indexFile});
                    }
                }
            } finally {
                c.close();
            }
            // 补目录里未进库的文件（跳过索引/设置/日志/归档索引本身）。
            Set<String> inDb = new HashSet<>();
            Cursor c2 = db.query(TABLE_ENTRIES, new String[]{COL_FILE},
                    COL_INDEX_FILE + "=?", new String[]{"index.jsonl"},
                    null, null, null);
            try {
                while (c2.moveToNext()) {
                    inDb.add(c2.getString(0));
                }
            } finally {
                c2.close();
            }
            for (Map.Entry<String, File> entry : diskFiles.entrySet()) {
                File f = entry.getValue();
                String rel = entry.getKey();
                String n = f.getName();
                if (inDb.contains(rel) || isSkipFile(n)) {
                    continue;
                }
                ContentValues v = new ContentValues();
                v.put(COL_FILE, rel);
                v.put(COL_INDEX_FILE, "index.jsonl");
                v.put(COL_MD5, "");
                v.put(COL_TIME, f.lastModified());
                v.put(COL_TIME_STR, CaptureStore.formatTime(f.lastModified()));
                v.put(COL_HOOK, "—");
                v.put(COL_NAME, n);
                v.put(COL_SIZE, f.length());
                String kind = kindForFile(n);
                v.put(COL_KIND, kind);
                String[] tags = CaptureStore.tagsFor("—", n, kind);
                v.put(COL_BUSINESS, tags.length > 0 ? tags[0] : "其他");
                v.put(COL_API, "");
                v.put(COL_TAGS, joinTags(tags));
                long rowId = db.insertWithOnConflict(TABLE_ENTRIES, null, v,
                        SQLiteDatabase.CONFLICT_IGNORE);
                if (rowId >= 0) {
                    added++;
                }
            }
            putMeta(db, META_DIR_BYTES, Long.toString(dirBytes));
            db.setTransactionSuccessful();
        } finally {
            db.endTransaction();
        }
        // 实测占用同步给容量计数（新一代），支付宝进程不用等周校准。
        CaptureStore.resetCapacityCounter(dirBytes);
        return added + "/" + removed;
    }

    /** 删一条记录（查看器里点开发现文件已被删时用，顺手清掉脏行）。 */
    public void deleteEntry(String file, String indexFile) {
        SQLiteDatabase db = getWritableDatabase();
        db.delete(TABLE_ENTRIES, COL_FILE + "=? AND " + COL_INDEX_FILE + "=?",
                new String[]{file, indexFile});
    }

    /** 清空全部索引（“清空”删文件后调用；偏移与行数、占用一并清零）。 */
    public void clearAll() {
        SQLiteDatabase db = getWritableDatabase();
        db.beginTransaction();
        try {
            db.delete(TABLE_ENTRIES, null, null);
            db.delete(TABLE_META, null, null);
            db.setTransactionSuccessful();
        } finally {
            db.endTransaction();
        }
    }

    /**
     * 按 kind 删索引行：删掉指定索引下、kind 在给定集合里的行，
     * 返回被删行的文件名（调用方再删磁盘文件）。没有匹配行返回空列表。
     */
    public List<String> deleteByKinds(String indexFile, Set<String> kinds) {
        List<String> files = new ArrayList<>();
        if (kinds == null || kinds.isEmpty()) {
            return files;
        }
        StringBuilder where = new StringBuilder(COL_INDEX_FILE + "=? AND " + COL_KIND + " IN (");
        List<String> args = new ArrayList<>();
        args.add(indexFile);
        boolean first = true;
        for (String k : kinds) {
            if (!first) {
                where.append(',');
            }
            first = false;
            where.append('?');
            args.add(k);
        }
        where.append(')');
        String[] argArr = args.toArray(new String[0]);
        SQLiteDatabase db = getWritableDatabase();
        db.beginTransaction();
        try {
            Cursor c = db.query(TABLE_ENTRIES, new String[]{COL_FILE},
                    where.toString(), argArr, null, null, null);
            try {
                while (c.moveToNext()) {
                    String f = c.getString(0);
                    if (f != null && !f.isEmpty()
                            && !f.startsWith(INDEX_ONLY_FILE_PREFIX)) {
                        files.add(f);
                    }
                }
            } finally {
                c.close();
            }
            db.delete(TABLE_ENTRIES, where.toString(), argArr);
            db.setTransactionSuccessful();
        } finally {
            db.endTransaction();
        }
        return files;
    }

    private static boolean isSkipFile(String name) {
        for (String s : SKIP_NAMES) {
            if (s.equals(name)) {
                return true;
            }
        }
        if (name.startsWith("rpc_census_")) {
            return true;
        }
        if (name.startsWith("index-") && name.endsWith(".jsonl")) {
            return true;
        }
        if (name.contains(".tmp")) {
            return true;
        }
        return false;
    }

    static String kindForFile(String name) {
        if (name.endsWith(".dis.txt")) {
            return "dis";
        }
        if (name.endsWith(".js")) {
            return "js";
        }
        if (name.endsWith(".bin")) {
            return "bin";
        }
        return "file";
    }

    static String joinTags(String[] tags) {
        if (tags == null || tags.length == 0) {
            return "";
        }
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < tags.length; i++) {
            if (i > 0) {
                sb.append('\u0001');
            }
            sb.append(tags[i]);
        }
        return sb.toString();
    }

    // ================= 索引行解析（从 MainActivity 挪来，行为不变） =================

    /** 四件套旧原始名写人话（与 CaptureStore.noteXr40Capture 同口径）；
     * 已是人话名（新模块写的）原样返回。 */
    private static String humanXr40Name(String name) {
        if (name == null) {
            return "";
        }
        if (name.startsWith("group_") || name.startsWith("group")) {
            return "密封脚本四件套 " + name;
        }
        if (name.startsWith("aead_key")) {
            return "密封脚本 aead_key" + name.substring("aead_key".length());
        }
        if (name.startsWith("aad")) {
            return "密封脚本 aad" + name.substring("aad".length());
        }
        if (name.startsWith("key_")) {
            return "握手 enckey " + name.substring("key_".length());
        }
        return name;
    }

    /** 一行 index.jsonl 解析为入库值；解析失败返回 null。 */
    private static ContentValues parseIndexLineToValues(String line, String indexName) {
        try {
            String hook = CaptureStore.extractStringField(line, "hook");
            String name = CaptureStore.extractStringField(line, "name");
            String file = CaptureStore.extractStringField(line, "file");
            String timeStr = CaptureStore.extractStringField(line, "timeStr");
            long time = extractLongField(line, "time");
            long size = extractLongField(line, "size");
            String kind = CaptureStore.extractStringField(line, "kind");
            String md5 = CaptureStore.extractStringField(line, "md5");
            // v2.0.59：四件套记录归「XR脚本」。分身支付宝未重启时旧模块
            // 仍写 kind=trigger + 原始 group 名，导入侧统一归 xrs 并写人话，
            // 不等重启才显示。
            boolean xr40 = "xr40sealed".equals(hook);
            if (xr40) {
                kind = "xrs";
                name = humanXr40Name(name);
            }
            // v2.0.70：共享模块（getSealedModule/sealed-cipher）旧记录
            // kind=trigger，导入侧统一归 XR脚本，不等新模块重启。
            boolean sealedModule = "sealed-cipher".equals(hook)
                    || (hook != null && hook.endsWith(".getSealedModule"));
            if (sealedModule) {
                kind = "xrs";
                if (name != null && !name.startsWith("共享模块")) {
                    name = "共享模块 " + name;
                }
            }
            // v2.0.59：file 空是 index-only 记录（四件套/trigger 等，信息全在
            // name 里），不能整行丢弃——合成主键入库，查询时还原为空，
            // 点击走详情查看（MainActivity 已有 file 空分支）。
            if (file == null || file.isEmpty()) {
                file = INDEX_ONLY_FILE_PREFIX + (hook == null ? "" : hook)
                        + "/" + time + "/" + (name == null ? "" : name);
            }
            // v2.0：index 里有 tags 就直接读；老 index 没有时按同一规则现场推断。
            // 四件套旧 tags 里是 trigger，归类后重算。
            String[] tags = (xr40 || sealedModule) ? null : extractTagsField(line);
            if (tags == null || tags.length == 0) {
                tags = CaptureStore.tagsFor(hook, name, kind);
            }
            String business = tags.length > 0 ? tags[0]
                    : CaptureStore.businessTag(name);
            String api = "";
            if (("rpc".equals(kind) || "mtop".equals(kind)) && tags.length > 3) {
                api = tags[3];
            }
            ContentValues v = new ContentValues();
            v.put(COL_FILE, file);
            v.put(COL_INDEX_FILE, indexName);
            v.put(COL_MD5, md5 == null ? "" : md5);
            v.put(COL_TIME, time);
            v.put(COL_TIME_STR, timeStr == null ? "" : timeStr);
            v.put(COL_HOOK, hook == null ? "" : hook);
            v.put(COL_NAME, name == null ? "" : name);
            v.put(COL_SIZE, size);
            v.put(COL_KIND, kind == null ? "" : kind);
            v.put(COL_BUSINESS, business);
            v.put(COL_API, api);
            v.put(COL_TAGS, joinTags(tags));
            return v;
        } catch (Exception ignored) {
            return null;
        }
    }

    /** 取一行 JSON 里的长整数字段（time/size 这类数值字段没有引号）。 */
    private static long extractLongField(String json, String key) {
        String needle = "\"" + key + "\":";
        int i = json.indexOf(needle);
        if (i < 0) {
            return 0;
        }
        int s = i + needle.length();
        int e = s;
        while (e < json.length()
                && (Character.isDigit(json.charAt(e)) || json.charAt(e) == '-')) {
            e++;
        }
        if (e == s) {
            return 0;
        }
        try {
            return Long.parseLong(json.substring(s, e));
        } catch (NumberFormatException ignored) {
            return 0;
        }
    }

    /** 取一行 JSON 里的 tags 数组（["a","b",...]）；没有该字段返回 null。 */
    private static String[] extractTagsField(String json) {
        int i = json.indexOf("\"tags\":[");
        if (i < 0) {
            return null;
        }
        int s = json.indexOf('[', i);
        int e = json.indexOf(']', s);
        if (e < 0) {
            return null;
        }
        String inner = json.substring(s + 1, e);
        List<String> tags = new ArrayList<>();
        int p = 0;
        while (p < inner.length()) {
            int q1 = inner.indexOf('"', p);
            if (q1 < 0) {
                break;
            }
            int q2 = inner.indexOf('"', q1 + 1);
            if (q2 < 0) {
                break;
            }
            tags.add(inner.substring(q1 + 1, q2));
            p = q2 + 1;
        }
        return tags.toArray(new String[0]);
    }

    // ================= meta 小表 =================

    private static long getMetaLong(SQLiteDatabase db, String key, long def) {
        Cursor c = null;
        try {
            c = db.query(TABLE_META, new String[]{"value"}, "key=?",
                    new String[]{key}, null, null, null);
            if (c.moveToFirst()) {
                try {
                    return Long.parseLong(c.getString(0));
                } catch (Exception ignored) {
                    return def;
                }
            }
            return def;
        } finally {
            if (c != null) {
                c.close();
            }
        }
    }

    private static void putMeta(SQLiteDatabase db, String key, String value) {
        ContentValues v = new ContentValues();
        v.put("key", key);
        v.put("value", value);
        db.insertWithOnConflict(TABLE_META, null, v,
                SQLiteDatabase.CONFLICT_REPLACE);
    }
}
