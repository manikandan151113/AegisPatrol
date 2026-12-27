import { Component, type ReactNode } from "react";

/** Keeps one broken view from blanking the whole dashboard. */
export class ErrorBoundary extends Component<{ children: ReactNode; resetKey: string }, { failed: boolean }> {
  state = { failed: false };

  static getDerivedStateFromError() {
    return { failed: true };
  }

  componentDidUpdate(prev: { resetKey: string }) {
    if (prev.resetKey !== this.props.resetKey && this.state.failed) this.setState({ failed: false });
  }

  render() {
    if (this.state.failed) {
      return (
        <p className="notice notice-risk" role="alert">
          This view couldn't be shown. Go back to the queue and open the case again. No data was changed.
        </p>
      );
    }
    return this.props.children;
  }
}
