import java.sql.*;

// 数据库连接持有者（语料桩：真实应用里由容器注入）。
public class Db {
    public static Connection getConnection() throws SQLException {
        return DriverManager.getConnection("jdbc:h2:mem:users");
    }
}
