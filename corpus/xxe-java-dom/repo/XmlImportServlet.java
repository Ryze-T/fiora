import java.io.*;
import javax.servlet.http.*;
import javax.servlet.annotation.*;

// 入口：请求体 XML 直达 XmlImport.parse —— 用户可控文档进入未加固的解析器。
@WebServlet("/import")
public class XmlImportServlet extends HttpServlet {
    @Override
    protected void doPost(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        try {
            String xml = req.getReader().lines().reduce("", (a, b) -> a + "\n" + b);
            new XmlImport().parse(xml);
            resp.getWriter().println("imported");
        } catch (Exception e) {
            resp.sendError(400, "bad xml");
        }
    }
}
