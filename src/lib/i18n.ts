export type Locale = 'vi' | 'en';

export interface Translations {
  brand: string;
  transferDirectionLabel: string;
  tabSend: string;
  tabReceive: string;
  modeFile: string;
  modeText: string;
  dropzoneTitle: string;
  dropzoneHint: string;
  chooseFile: string;
  changeFile: string;
  textPlaceholder: string;
  textLabel: string;
  textSizeLabel: string;
  passwordToggle: string;
  passwordHint: string;
  passwordPlaceholder: string;
  generatePassword: string;
  createTransfer: string;
  creatingSession: string;
  waitingTitle: string;
  waitingSubtitle: string;
  codeLabel: string;
  copyCode: string;
  copied: string;
  copyLink: string;
  linkCopied: string;
  qrHint: string;
  cancelTransfer: string;
  encryptedLabel: string;
  plainLabel: string;
  receiveHeading: string;
  receiveSubheading: string;
  codeInputLabel: string;
  codeInputPlaceholder: string;
  connectBtn: string;
  connecting: string;
  unlockTitle: string;
  unlockSubtitle: string;
  unlockPasswordLabel: string;
  unlockBtn: string;
  unlocking: string;
  wrongPassword: string;
  streamingSend: string;
  streamingReceive: string;
  speedLabel: string;
  progressLabel: string;
  transferredLabel: string;
  chunksLabel: string;
  completeSendTitle: string;
  completeSendSub: string;
  completeReceiveTitle: string;
  completeReceiveSub: string;
  downloadFile: string;
  fileSavedLabel: string;
  copyText: string;
  newTransfer: string;
  sessionDestroyed: string;
  errorTitle: string;
  tryAgain: string;
  emptyFileError: string;
  emptyTextError: string;
  invalidCodeError: string;
  shortPasswordError: string;
  wsError: string;
  peerDisconnected: string;
  errNotFound: string;
  errBusy: string;
  errExpired: string;
  errRateLimited: string;
  errNatBlocked: string;
  switchLangLabel: string;
}

export const TRANSLATIONS: Record<Locale, Translations> = {
  vi: {
    brand: 'SendFile',
    transferDirectionLabel: 'Chế độ gửi hoặc nhận',
    tabSend: 'Gửi',
    tabReceive: 'Nhận',
    modeFile: 'Tệp tin',
    modeText: 'Văn bản',
    dropzoneTitle: 'Kéo thả tệp vào đây hoặc chọn từ máy',
    dropzoneHint: 'Giữ nguyên dung lượng gốc · 64 KB mỗi mảnh',
    chooseFile: 'Chọn tệp',
    changeFile: 'Đổi tệp',
    textPlaceholder: 'Dán văn bản hoặc liên kết cần gửi...',
    textLabel: 'Nội dung văn bản',
    textSizeLabel: 'Dung lượng',
    passwordToggle: 'Đặt mật khẩu (Mã hóa đầu-cuối)',
    passwordHint: 'Khuyên dùng cho tệp nhạy cảm · PBKDF2-SHA512 (600k) + ECDH P-384.',
    passwordPlaceholder: 'Nhập mật khẩu...',
    generatePassword: 'Tạo mật khẩu mạnh',
    createTransfer: 'Tạo mã 12 số & QR',
    creatingSession: 'Đang tạo mã...',
    waitingTitle: 'Chờ thiết bị nhận kết nối',
    waitingSubtitle: 'Giữ tab này mở cho đến khi truyền xong.',
    codeLabel: 'Mã 12 chữ số',
    copyCode: 'Chép mã',
    copied: 'Đã chép',
    copyLink: 'Chép link',
    linkCopied: 'Đã chép link',
    qrHint: 'Quét QR để tự điền mã',
    cancelTransfer: 'Hủy',
    encryptedLabel: 'E2EE · ECDH P-384 · AES-256-GCM',
    plainLabel: 'ECDH P-384 · AES-256-GCM',
    receiveHeading: 'Nhập mã 12 chữ số',
    receiveSubheading: 'Nhập mã từ thiết bị gửi hoặc quét mã QR.',
    codeInputLabel: 'Mã 12 chữ số',
    codeInputPlaceholder: '0000-0000-0000',
    connectBtn: 'Nhận dữ liệu',
    connecting: 'Đang kết nối...',
    unlockTitle: 'Nhập mật khẩu để giải mã',
    unlockSubtitle: 'Dữ liệu được giải mã trực tiếp trên trình duyệt của bạn.',
    unlockPasswordLabel: 'Mật khẩu',
    unlockBtn: 'Giải mã & Nhận',
    unlocking: 'Đang kiểm tra...',
    wrongPassword: 'Mật khẩu không đúng. Vui lòng thử lại.',
    streamingSend: 'Đang gửi',
    streamingReceive: 'Đang nhận',
    speedLabel: 'Tốc độ',
    progressLabel: 'Tiến độ',
    transferredLabel: 'Đã truyền',
    chunksLabel: 'Mảnh 64 KB',
    completeSendTitle: 'Đã gửi xong',
    completeSendSub: 'Phiên truyền và mã 12 chữ số đã tự hủy.',
    completeReceiveTitle: 'Đã nhận xong',
    completeReceiveSub: 'Phiên truyền đã tự hủy.',
    downloadFile: 'Tải về',
    fileSavedLabel: 'Đã bắt đầu tải về và giải phóng bộ nhớ tạm.',
    copyText: 'Copy',
    newTransfer: 'Phiên mới',
    sessionDestroyed: 'Đã hủy phiên',
    errorTitle: 'Không thể kết nối',
    tryAgain: 'Thử lại',
    emptyFileError: 'Vui lòng chọn một tệp tin.',
    emptyTextError: 'Vui lòng nhập nội dung văn bản.',
    invalidCodeError: 'Vui lòng nhập đủ 12 chữ số.',
    shortPasswordError: 'Mật khẩu cần ít nhất 4 ký tự.',
    wsError: 'Không thể thiết lập kết nối P2P. Vui lòng kiểm tra kết nối mạng và thử lại.',
    peerDisconnected: 'Thiết bị còn lại đã ngắt kết nối. Phiên đã tự hủy.',
    errNotFound: 'Chưa tìm thấy mã này. Hãy kiểm tra lại mã hoặc chờ máy gửi sẵn sàng rồi thử lại.',
    errBusy: 'Mã này đã có thiết bị khác đang kết nối.',
    errExpired: 'Phiên truyền đã hết hạn chờ và tự hủy.',
    errRateLimited: 'Thao tác quá nhanh. Vui lòng đợi một lát rồi thử lại.',
    errNatBlocked: 'Mạng NAT đối xứng hoặc tường lửa chặn kết nối P2P trực tiếp. Hãy thử đổi mạng hoặc cấu hình TURN miễn phí trong biến môi trường.',
    switchLangLabel: 'Đổi ngôn ngữ',
  },
  en: {
    brand: 'SendFile',
    transferDirectionLabel: 'Transfer direction',
    tabSend: 'Send',
    tabReceive: 'Receive',
    modeFile: 'File',
    modeText: 'Text',
    dropzoneTitle: 'Drop a file here or browse',
    dropzoneHint: 'Original quality · 64 KB chunks',
    chooseFile: 'Choose File',
    changeFile: 'Change File',
    textPlaceholder: 'Paste text or links to send...',
    textLabel: 'Text content',
    textSizeLabel: 'Size',
    passwordToggle: 'Password protect (Client-side E2EE)',
    passwordHint: 'Recommended for sensitive files · PBKDF2-SHA512 (600k) + ECDH P-384.',
    passwordPlaceholder: 'Enter password...',
    generatePassword: 'Generate strong password',
    createTransfer: 'Generate Code & QR',
    creatingSession: 'Creating...',
    waitingTitle: 'Waiting for receiver',
    waitingSubtitle: 'Keep this tab open until the transfer finishes.',
    codeLabel: '12-Digit Code',
    copyCode: 'Copy Code',
    copied: 'Copied',
    copyLink: 'Copy Link',
    linkCopied: 'Link Copied',
    qrHint: 'Scan QR to pre-fill code',
    cancelTransfer: 'Cancel',
    encryptedLabel: 'E2EE · ECDH P-384 · AES-256-GCM',
    plainLabel: 'ECDH P-384 · AES-256-GCM',
    receiveHeading: 'Enter 12-digit code',
    receiveSubheading: 'Type the code from the sender or scan the QR code.',
    codeInputLabel: '12-Digit Code',
    codeInputPlaceholder: '0000-0000-0000',
    connectBtn: 'Receive',
    connecting: 'Connecting...',
    unlockTitle: 'Enter password to decrypt',
    unlockSubtitle: 'Decryption runs locally in your browser.',
    unlockPasswordLabel: 'Password',
    unlockBtn: 'Decrypt & Receive',
    unlocking: 'Verifying...',
    wrongPassword: 'Incorrect password. Please try again.',
    streamingSend: 'Sending',
    streamingReceive: 'Receiving',
    speedLabel: 'Speed',
    progressLabel: 'Progress',
    transferredLabel: 'Transferred',
    chunksLabel: '64 KB Chunks',
    completeSendTitle: 'Transfer complete',
    completeSendSub: 'The session and 12-digit code have been destroyed.',
    completeReceiveTitle: 'Transfer received',
    completeReceiveSub: 'The relay session has been destroyed.',
    downloadFile: 'Download',
    fileSavedLabel: 'Download started and temporary Blob memory released.',
    copyText: 'Copy',
    newTransfer: 'New Transfer',
    sessionDestroyed: 'Session cleared',
    errorTitle: 'Connection interrupted',
    tryAgain: 'Try Again',
    emptyFileError: 'Please choose a file first.',
    emptyTextError: 'Please enter some text first.',
    invalidCodeError: 'Please enter all 12 digits.',
    shortPasswordError: 'Password must be at least 4 characters.',
    wsError: 'Could not establish a P2P connection. Please check your network and try again.',
    peerDisconnected: 'The other device disconnected. Session cleared.',
    errNotFound: 'Code not found yet. Check the code or wait for the sender to be ready, then retry.',
    errBusy: 'Another receiver is already connected to this code.',
    errExpired: 'This transfer session timed out and was cleared.',
    errRateLimited: 'Too many requests. Please wait a moment and try again.',
    errNatBlocked: 'Symmetric NAT or strict firewall blocked direct P2P. Try switching networks or configuring a free TURN server in environment variables.',
    switchLangLabel: 'Switch language',
  },
};
