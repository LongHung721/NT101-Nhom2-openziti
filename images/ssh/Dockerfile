# Máy chủ SSH giả lập cho lab (dịch vụ thứ hai cần giấu, phục vụ kịch bản "di chuyển ngang").
#
# CỐ Ý KHÔNG có tài khoản đăng nhập được: tắt mật khẩu, không có khóa công khai nào.
# Mục đích chỉ là có một dịch vụ sshd thật để chứng minh:
#   - identity có quyền (admin-01) kết nối tới ssh.ziti được: thấy banner "SSH-2.0-OpenSSH_..."
#     và lỗi "Permission denied (publickey)" (đã tới tận sshd nhưng không có khóa)
#   - identity không có quyền (client-01, client-02) không chạm tới được sshd
# Khóa host được sinh khi container khởi động, không nằm trong image.
ARG ALPINE_VERSION=3.20
FROM alpine:${ALPINE_VERSION}

RUN apk add --no-cache openssh \
 && printf '%s\n' \
      'PasswordAuthentication no' \
      'KbdInteractiveAuthentication no' \
      'PermitRootLogin no' \
      'AuthenticationMethods publickey' \
      >> /etc/ssh/sshd_config

EXPOSE 22
CMD ["sh", "-c", "ssh-keygen -A && exec /usr/sbin/sshd -D -e"]
