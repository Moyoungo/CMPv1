package com.cmp.sim;

public final class OnlineStats {
    public final int dim;
    public long n;
    public double[] mean;
    public double dot;
    public OnlineStats(int dim){
        this.dim = dim; this.n=0; this.mean=new double[dim]; this.dot=0.0;
    }
    public void add(float[] v){
        if (v.length != dim) throw new IllegalArgumentException("dim mismatch");
        n++;
        for (int i=0;i<dim;i++){
            double delta = v[i] - mean[i];
            mean[i] += delta / n;
            dot += v[i]*v[i];
        }
    }
    public void merge(OnlineStats other){
        if (other.dim != this.dim) throw new IllegalArgumentException("dim mismatch");
        if (other.n == 0) return;
        if (this.n == 0) { this.n = other.n; this.mean = other.mean.clone(); this.dot = other.dot; return; }
        long nTot = this.n + other.n;
        for (int i=0;i<dim;i++){
            this.mean[i] = (this.n * this.mean[i] + other.n * other.mean[i]) / nTot;
        }
        this.dot += other.dot;
        this.n = nTot;
    }
}