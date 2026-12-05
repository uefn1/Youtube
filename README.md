# YouTube Auto Scroll for Android

YouTubeをAndroid WebViewで開くシンプルなアプリです。

## 機能

- YouTube Shorts：動画の再生終了を検出して次のShortsへ進みます
- 通常フィード：ホーム、登録チャンネルなどのフィードを約4.5秒ごとに自動スクロールします
- 画面右下のボタンで自動動作を手動ON/OFFできます（初期状態はOFF）

## APKのビルド

GitHub Actionsの **Build Android APK** ワークフローを実行してください。mainブランチへのpushでも自動実行されます。

完了後、Actionsの実行ページにあるArtifactsから `youtube-auto-scroll-debug-apk` をダウンロードし、APKをAndroid端末にインストールしてください。

## 注意

YouTubeのWeb画面やボタン構造は変更されることがあります。Shortsの自動送りは動画終了イベントと次へ操作の検出に依存するため、YouTube側の変更によって動作しなくなる場合があります。ログインや再生の可否もWebView・YouTube側の仕様に依存します。
