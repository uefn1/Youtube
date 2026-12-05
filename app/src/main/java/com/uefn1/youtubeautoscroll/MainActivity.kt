package com.uefn1.youtubeautoscroll

import android.app.Activity
import android.graphics.Color
import android.os.Bundle
import android.view.Gravity
import android.webkit.WebChromeClient
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.Button
import android.widget.FrameLayout
import android.widget.Toast

class MainActivity : Activity() {
    private lateinit var webView: WebView
    private lateinit var toggleButton: Button
    private var autoScrollEnabled = false

    private val autoScrollScript = """
        (function() {
          if (window.__ytAutoScrollInstalled) return;
          window.__ytAutoScrollInstalled = true;
          window.__ytAutoScrollEnabled = false;
          let lastAdvanceAt = 0;

          const isShorts = () => location.pathname.startsWith('/shorts/');
          const isFeed = () => {
            const p = location.pathname;
            return p === '/' || p.startsWith('/feed') || p.startsWith('/results');
          };

          function advanceShort() {
            const buttons = Array.from(document.querySelectorAll(
              'ytd-shorts button, ytd-reel-video-renderer[is-active] button, button'
            ));
            const next = buttons.find(b => {
              const label = ((b.getAttribute('aria-label') || '') + ' ' +
                (b.getAttribute('title') || '')).toLowerCase();
              return label.includes('next') || label.includes('次へ');
            });
            if (next) {
              next.click();
            } else {
              document.dispatchEvent(new KeyboardEvent('keydown', {
                key: 'ArrowDown', code: 'ArrowDown', keyCode: 40,
                which: 40, bubbles: true, cancelable: true
              }));
            }
          }

          document.addEventListener('ended', function(event) {
            if (!window.__ytAutoScrollEnabled || !isShorts()) return;
            const now = Date.now();
            if (now - lastAdvanceAt < 1500) return;
            lastAdvanceAt = now;
            advanceShort();
          }, true);

          window.__ytAutoScrollSet = function(enabled) {
            window.__ytAutoScrollEnabled = !!enabled;
          };

          setInterval(function() {
            if (!window.__ytAutoScrollEnabled || isShorts() || !isFeed()) return;
            if (document.visibilityState !== 'visible') return;
            if (document.querySelector('[aria-modal="true"], tp-yt-iron-dropdown[opened]')) return;
            const step = Math.max(420, Math.floor(window.innerHeight * 0.72));
            window.scrollBy({ top: step, left: 0, behavior: 'smooth' });
          }, 4500);
        })();
    """.trimIndent()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val root = FrameLayout(this)
        webView = WebView(this).apply {
            settings.javaScriptEnabled = true
            settings.domStorageEnabled = true
            settings.mediaPlaybackRequiresUserGesture = false
            settings.useWideViewPort = true
            settings.loadWithOverviewMode = true
            webChromeClient = WebChromeClient()
            webViewClient = object : WebViewClient() {
                override fun onPageFinished(view: WebView?, url: String?) {
                    super.onPageFinished(view, url)
                    installAutoScroll()
                }
            }
        }
        root.addView(webView, FrameLayout.LayoutParams(
            FrameLayout.LayoutParams.MATCH_PARENT,
            FrameLayout.LayoutParams.MATCH_PARENT
        ))

        toggleButton = Button(this).apply {
            text = "自動スクロール：OFF"
            isAllCaps = false
            setTextColor(Color.WHITE)
            setBackgroundColor(Color.rgb(210, 35, 35))
            setOnClickListener {
                autoScrollEnabled = !autoScrollEnabled
                updateToggle()
                installAutoScroll()
                Toast.makeText(
                    this@MainActivity,
                    if (autoScrollEnabled) "自動スクロールをONにしました" else "自動スクロールをOFFにしました",
                    Toast.LENGTH_SHORT
                ).show()
            }
        }
        val buttonParams = FrameLayout.LayoutParams(
            FrameLayout.LayoutParams.WRAP_CONTENT,
            FrameLayout.LayoutParams.WRAP_CONTENT,
            Gravity.BOTTOM or Gravity.END
        ).apply {
            setMargins(0, 0, dp(16), dp(24))
        }
        root.addView(toggleButton, buttonParams)
        setContentView(root)

        if (savedInstanceState != null) {
            webView.restoreState(savedInstanceState)
        } else {
            webView.loadUrl("https://m.youtube.com/")
        }
    }

    private fun installAutoScroll() {
        if (!::webView.isInitialized) return
        webView.evaluateJavascript(autoScrollScript, null)
        webView.evaluateJavascript(
            "if (window.__ytAutoScrollSet) window.__ytAutoScrollSet($autoScrollEnabled);",
            null
        )
    }

    private fun updateToggle() {
        toggleButton.text = if (autoScrollEnabled) {
            "自動スクロール：ON"
        } else {
            "自動スクロール：OFF"
        }
        toggleButton.setBackgroundColor(
            if (autoScrollEnabled) Color.rgb(35, 145, 75) else Color.rgb(210, 35, 35)
        )
    }

    private fun dp(value: Int): Int =
        (value * resources.displayMetrics.density).toInt()

    override fun onSaveInstanceState(outState: Bundle) {
        webView.saveState(outState)
        super.onSaveInstanceState(outState)
    }

    @Deprecated("Deprecated in Android API")
    override fun onBackPressed() {
        if (::webView.isInitialized && webView.canGoBack()) {
            webView.goBack()
        } else {
            super.onBackPressed()
        }
    }

    override fun onDestroy() {
        if (::webView.isInitialized) {
            webView.stopLoading()
            webView.destroy()
        }
        super.onDestroy()
    }
}
