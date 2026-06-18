## 1. Nội dung Prompt sau khi tối ưu

> **Prompt tối ưu:**
> "Tôi đang phát triển tính năng thanh toán trực tuyến qua VNPay bằng Java. Hãy viết giúp tôi lớp `VNPayPaymentService`.
> **Yêu cầu kỹ thuật và Bảo mật:**
>
> 1. Tuyệt đối KHÔNG hardcode API Key, `HASH_SECRET` hoặc bất kỳ thông tin cấu hình nhạy cảm nào trực tiếp vào mã nguồn.
> 2. Yêu cầu nạp khóa bí mật `HASH_SECRET` và URL cấu hình từ biến môi trường (Environment Variable) bằng cách sử dụng hàm `System.getenv()`.
> 3. Hãy viết thêm logic kiểm tra (validation): Nếu biến môi trường bị thiếu (null hoặc rỗng), hệ thống phải lập tức ném ra ngoại lệ phù hợp (`IllegalStateException` hoặc ngoại lệ tùy chỉnh) kèm thông báo rõ ràng để đảm bảo an toàn, tránh lỗi vận hành (fail-fast).
> 4. Cung cấp các phương thức cơ bản để khởi tạo và băm dữ liệu chuỗi (Hash) theo chuẩn VNPay."

---

## 2. Đoạn mã nguồn Java hoàn chỉnh và an toàn (Do AI sinh ra)

```java
import java.io.UnsupportedEncodingException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.SortedMap;
import java.util.TreeMap;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Dịch vụ xử lý thanh toán VNPay.
 * Đảm bảo an toàn thông tin bằng cách cấu hình qua Biến môi trường (Environment Variables).
 */
public class VNPayPaymentService {

    private static final String VNP_HASH_SECRET;
    private static final String VNP_URL;

    // Khối static block để nạp và kiểm tra cấu hình ngay khi class được tải
    static {
        VNP_HASH_SECRET = System.getenv("VNPAY_HASH_SECRET");
        VNP_URL = System.getenv("VNPAY_URL");

        // RÀNG BUỘC BẢO MẬT & VẬN HÀNH: Kiểm tra biến môi trường nghiêm ngặt
        if (VNP_HASH_SECRET == null || VNP_HASH_SECRET.trim().isEmpty()) {
            throw new IllegalStateException("CRITICAL ERROR: Biến môi trường 'VNPAY_HASH_SECRET' chưa được thiết lập!");
        }
        if (VNP_URL == null || VNP_URL.trim().isEmpty()) {
            throw new IllegalStateException("CRITICAL ERROR: Biến môi trường 'VNPAY_URL' chưa được thiết lập!");
        }
    }

    /**
     * Tạo URL thanh toán VNPay từ danh sách các tham số truyền vào
     */
    public String createPaymentUrl(Map<String, String> vnpParams) throws UnsupportedEncodingException {
        SortedMap<String, String> fields = new TreeMap<>(vnpParams);
        StringBuilder query = new StringBuilder();
        StringBuilder hashData = new StringBuilder();

        for (Map.Entry<String, String> entry : fields.entrySet()) {
            String fieldName = entry.getKey();
            String fieldValue = entry.getValue();

            if (fieldValue != null && !fieldValue.isEmpty()) {
                // Xây dựng hash data (dữ liệu để băm kiểm tra bảo mật)
                hashData.append(fieldName).append('=').append(URLEncoder.encode(fieldValue, StandardCharsets.US_ASCII.toString()));
                // Xây dựng query string cho URL
                query.append(URLEncoder.encode(fieldName, StandardCharsets.US_ASCII.toString()))
                     .append('=')
                     .append(URLEncoder.encode(fieldValue, StandardCharsets.US_ASCII.toString()));

                query.append('&');
                hashData.append('&');
            }
        }

        // Xóa dấu '&' thừa ở cuối chuỗi
        if (query.length() > 0) {
            query.setLength(query.length() - 1);
            hashData.setLength(hashData.length() - 1);
        }

        // Thực hiện băm dữ liệu với Secret Key lấy từ biến môi trường
        String vnpSecureHash = hmacSHA512(VNP_HASH_SECRET, hashData.toString());

        // Tạo URL hoàn chỉnh
        return VNP_URL + "?" + query.toString() + "&vnp_SecureHash=" + vnpSecureHash;
    }

    /**
     * Thuật toán băm HMAC-SHA512 phục vụ kiểm định toàn vẹn dữ liệu của VNPay
     */
    private String hmacSHA512(String key, String data) {
        try {
            if (key == null || data == null) {
                throw new IllegalArgumentException("Key hoặc Data không được phép null");
            }
            Mac hmac512 = Mac.getInstance("HmacSHA512");
            SecretKeySpec secretKey = new SecretKeySpec(key.getBytes(StandardCharsets.UTF_8), "HmacSHA512");
            hmac512.init(secretKey);
            byte[] result = hmac512.doFinal(data.getBytes(StandardCharsets.UTF_8));

            StringBuilder sb = new StringBuilder();
            for (byte b : result) {
                sb.append(String.format("%02x", b));
            }
            return sb.toString();
        } catch (Exception e) {
            throw new RuntimeException("Lỗi xảy ra khi băm dữ liệu bảo mật HMAC-SHA512", e);
        }
    }
}
```
