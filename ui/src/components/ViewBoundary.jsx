import { Component, Suspense } from 'react'
import { RefreshCw } from 'lucide-react'

// Async bundles can disappear when the server upgrades under an open tab.
// Keep navigation available and offer a deliberate reload, never a reload loop.
export default class ViewBoundary extends Component {
  state = { failed: false }
  static getDerivedStateFromError() { return { failed: true } }
  render() {
    if (this.state.failed) return <div role="alert" className="p-8 text-center space-y-3">
      <h2 className="font-semibold">This view couldn’t load</h2>
      <p className="text-sm muted">Reload to get the latest version. Unsaved edits will be lost.</p>
      <button className="console-button" onClick={() => window.location.reload()}><RefreshCw size={15} />Reload app</button>
    </div>
    return <Suspense fallback={this.props.fallback ?? <p role="status" className="muted p-6 text-sm">Loading view…</p>}>
      {this.props.children}
    </Suspense>
  }
}
