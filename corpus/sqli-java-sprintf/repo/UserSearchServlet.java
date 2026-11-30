import java.io.*;
import java.sql.*;
import javax.servlet.http.*;
import javax.servlet.annotation.*;

// 入口：查询参数 name 直达 UserDao.find —— 用户可控字符串拼进 SQL。
@WebServlet("/users")
public class UserSearchServlet extends HttpServlet {
    @Override
    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        String name = req.getParameter("name");
        try {
            ResultSet rs = new UserDao().find(Db.getConnection(), name);
            PrintWriter out = resp.getWriter();
            while (rs.next()) out.println(rs.getString("name"));
        } catch (SQLException e) {
            resp.sendError(500, "db error");
        }
    }
}
