# Güvenlik politikası / Security policy

## Güvenlik açığı bildirme

EduTrace'te bir güvenlik açığı bulduysanız **herkese açık issue açmayın**. Bunun yerine:

- GitHub'da bu deponun **Security → Report a vulnerability** (özel bildirim) bağlantısını kullanın.

Bildirimde şunlar işimizi hızlandırır: etkilenen sürüm, adımlar, beklenen ve gerçekleşen sonuç.
Bildirimleri en kısa sürede, genelde birkaç gün içinde yanıtlamaya çalışırım; bu tek kişilik bir
proje olduğu için kesin süre veremem. Düzeltme yayınlanana kadar ayrıntıyı gizli tutarsanız
minnettar olurum.

## Desteklenen sürümler

Yalnızca en son sürüm (şu an 1.3.x) güvenlik düzeltmesi alır.

## Kapsam notları

- Motor yönetici yetkisiyle çalışır ve yalnızca bu bilgisayarda (127.0.0.1) dinler; panel erişimi
  oturum başına üretilen bir jetonla korunur. Bu sınırı aşan her bulgu önemlidir.
- Kurulum dosyası şimdilik imzasızdır; indirdiğiniz dosyanın SHA-256 değerini sürüm sayfasındaki
  değerle karşılaştırın.

## Reporting a vulnerability (English)

Please do not open a public issue. Use **Security → Report a vulnerability** on this repository.
Include the affected version, steps to reproduce, and the impact. Only the latest release (1.3.x)
receives security fixes.
