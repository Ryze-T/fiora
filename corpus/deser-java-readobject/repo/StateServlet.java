import java.io.*;
import javax.servlet.http.*;
import javax.servlet.annotation.*;

// 入口：HTTP 请求体原样交给 State.load —— 用户可控字节流直达反序列化 sink。
@WebServlet("/state")
public class StateServlet extends HttpServlet {
    @Override
    protected void doPost(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        try {
            InputStream in = req.getInputStream();
            ByteArrayOutputStream buf = new ByteArrayOutputStream();
            byte[] chunk = new byte[4096];
            int n;
            while ((n = in.read(chunk)) > 0) buf.write(chunk, 0, n);
            Object obj = new State().load(buf.toByteArray());
            resp.getWriter().println("ok: " + obj.getClass().getName());
        } catch (Exception e) {
            resp.sendError(400, "bad state");
        }
    }
}
