import { Component, type ErrorInfo, type ReactNode } from "react";
import { AlertTriangle, RotateCcw } from "lucide-react";
import { Button } from "./ui";

export class ErrorBoundary extends Component<{ children: ReactNode }, { error: Error | null }> {
  state = { error: null as Error | null };
  static getDerivedStateFromError(error: Error) { return { error }; }
  componentDidCatch(error: Error, info: ErrorInfo) { console.error("SentinelOps screen error", error, info.componentStack); }
  render() {
    if (this.state.error) return <div className="fatal-error"><span><AlertTriangle size={22} /></span><h1>This screen could not load</h1><p>Reload the page to try again. Your saved workspace data was not changed.</p><Button onClick={() => window.location.reload()}><RotateCcw size={15} /> Reload screen</Button></div>;
    return this.props.children;
  }
}
